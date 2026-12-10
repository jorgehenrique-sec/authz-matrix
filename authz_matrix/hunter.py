"""Caçador de falhas novas (zero-day hunting) — módulo ``hunter``.

Não procura falha conhecida: procura **comportamento inesperado**.

1. **Fuzzing inteligente**: muta entradas-semente (tipo, limite,
   encoding, estrutura JSON) e monitora anomalia — status novo, 500,
   stack trace, tempo e tamanho divergentes. Entrada que gera
   assinatura de resposta nova entra no **corpus** e é mutada de novo
   (cobertura aproximada por assinatura, como um fuzzer de cobertura
   simplificado).
2. **Análise diferencial**: mesma entrada entre identidades/papéis;
   anônimo recebendo o mesmo conteúdo sensível que o autenticado é
   candidato.
3. **Hipóteses de lógica de negócio**: valor negativo/zero, ID
   sequencial enumerável, troca de tenant e — só no modo agressivo,
   com alvos declarados pelo operador — reuso de cupom/token e race
   condition leve (paralelismo limitado).
4. **Triagem automática**: todo candidato é repetido (replay) antes de
   virar achado confirmado; severidade/confiança classificadas e
   evidência redigida.

Salvaguardas: roda atrás de ``--authorized`` + escopo, teto de casos,
somente GET no modo seguro (padrão), sem destruição. Checks com
efeito colateral (reuso/race) exigem ``--aggressive`` e alvo declarado
na configuração — nunca são disparados contra rota adivinhada.
"""

from __future__ import annotations

import hashlib
import json
import random
import re
import statistics
import urllib.parse
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, List, Optional, Tuple

from .core import Response, redact, similarity
from .findings import Finding
from .scope import MAX_CASES_HARD

STACK_MARKERS = re.compile(
    r"(Traceback \(most recent call last\)|NullPointerException|"
    r"at [a-z][\w.]*\([\w.]+\.java:\d+\)|Fatal error:|"
    r"Unhandled exception|System\.NullReference|"
    r"panic: runtime error|goroutine \d+ \[)", re.I)
SENSITIVE_KEYS = {"cpf", "email", "saldo", "total", "cliente", "senha",
                  "token", "documento", "endereco", "telefone"}
ID_PARAM = re.compile(r"(?i)(^id$|_id$|^codigo$|^numero$)")
TENANT_PARAM = re.compile(
    r"(?i)(tenant|org|empresa|company|account|cliente|loja|filial)")
NUMERIC_PARAM = re.compile(
    r"(?i)(quantidade|qtd|valor|preco|total|amount|price|qty|count|"
    r"desconto|discount|saldo|credito)")


def _signature(resp: Response) -> tuple:
    body = resp.body or ""
    keys: Tuple[str, ...] = ()
    try:
        parsed = json.loads(body)
        if isinstance(parsed, dict):
            keys = tuple(sorted(parsed.keys()))
    except (ValueError, TypeError):
        title = re.search(r"<title>([^<]{0,60})", body, re.I)
        keys = (title.group(1).strip(),) if title else ()
    size_bucket = 0 if len(body) < 100 else 1 if len(body) < 1000 else \
        2 if len(body) < 10000 else 3
    return (resp.status, size_bucket, keys,
            bool(STACK_MARKERS.search(body)))


def mutations(value: str) -> List[Tuple[str, str]]:
    """Mutações genéricas de uma entrada-semente (determinísticas)."""
    out: List[Tuple[str, str]] = [
        ("tipo-array", "[]"), ("tipo-objeto", "{}"),
        ("tipo-nulo", "null"), ("tipo-bool", "true"),
        ("json-aninhado", '{"a":{"b":[1,2,3]}}'),
        ("limite-zero", "0"), ("limite-negativo", "-1"),
        ("limite-grande", "999999999"), ("limite-int32", "2147483648"),
        ("limite-float", "1.5"), ("vazio", ""), ("espacos", "   "),
        ("longo", "A" * 2000), ("unicode", "café-💥-ñ"),
        ("encoding-duplo", "%252e%252e%252f"),
        ("null-byte", "teste%00.png"),
        ("controle", "a\r\nb"), ("aspas", "'\"`"),
    ]
    if str(value).lstrip("-").isdigit():
        out += [("tipo-texto", "abc"), ("negativo-grande", "-100"),
                ("float-negativo", "-1.5")]
    return out


class Hunter:
    def __init__(self, base_url: str, fetch_url, identities=None,
                 max_cases: int = 150, aggressive: bool = False,
                 seed: int = 1337):
        self.base_url = base_url.rstrip("/")
        self.fetch_url = fetch_url
        # identities: [(nome, papel, headers)]
        self.identities = identities or []
        self.max_cases = min(max(max_cases, 10), MAX_CASES_HARD)
        self.aggressive = aggressive
        self.rng = random.Random(seed)
        self.cases = 0
        self.skipped: List[str] = []
        self._seen_signatures = set()
        self._candidates: Dict[str, dict] = {}

    # -- transporte ---------------------------------------------------
    def _request(self, path: str, params: dict,
                 headers: Optional[dict] = None,
                 method: str = "GET", data: Optional[dict] = None
                 ) -> Optional[Response]:
        if self.cases >= self.max_cases:
            return None
        self.cases += 1
        query = urllib.parse.urlencode(params or {})
        url = self.base_url + path + (f"?{query}" if query else "")
        return self.fetch_url(url, method, data=data, headers=headers or {})

    def _candidate(self, check: str, severity: str, title: str,
                   target: str, detail: str, evidence: str,
                   remediation: str, replay) -> None:
        key = f"{check}|{target}"
        if key not in self._candidates:
            self._candidates[key] = {
                "check": check, "severity": severity, "title": title,
                "target": target, "detail": detail,
                "evidence": redact(evidence), "remediation": remediation,
                "replay": replay}

    # -- fuzzing inteligente ------------------------------------------
    def _baseline(self, path: str, params: dict,
                  headers: Optional[dict] = None):
        samples = []
        for _ in range(2):
            resp = self._request(path, params, headers)
            if resp is not None:
                samples.append(resp)
        if not samples:
            return None
        base = samples[0]
        base._median_elapsed = statistics.median(
            [s.elapsed for s in samples])  # type: ignore[attr-defined]
        self._seen_signatures.add(_signature(base))
        return base

    def _anomaly(self, base: Response, resp: Response) -> Optional[Tuple[str, str, str]]:
        """(check, severidade, descrição) ou None."""
        body = resp.body or ""
        if STACK_MARKERS.search(body) and not STACK_MARKERS.search(base.body or ""):
            return ("anomalia-stack-trace", "alta",
                    "resposta expõe stack trace/erro interno")
        if resp.status and resp.status >= 500 and (base.status or 0) < 500:
            return ("anomalia-500", "alta",
                    f"erro {resp.status} onde a semente responde "
                    f"{base.status}")
        if resp.status != base.status and resp.status not in (400, 401, 403,
                                                              404, 422):
            return ("anomalia-status", "media",
                    f"status mudou de {base.status} para {resp.status}")
        base_len, resp_len = len(base.body or ""), len(body)
        if resp.status == base.status and base_len > 50 and (
                resp_len > base_len * 3 or resp_len < base_len / 3) \
                and abs(resp_len - base_len) > 500:
            return ("anomalia-tamanho", "media",
                    f"tamanho divergente: {base_len} -> {resp_len} bytes")
        median = getattr(base, "_median_elapsed", base.elapsed or 0)
        if resp.elapsed > max(3 * median, median + 1.5) and resp.elapsed > 1.5:
            return ("anomalia-tempo", "media",
                    f"tempo divergente: {median:.2f}s -> {resp.elapsed:.2f}s")
        return None

    def _fuzz_seed(self, path: str, params: dict, round_no: int = 1,
                   headers: Optional[dict] = None) -> List[Tuple[str, dict]]:
        base = self._baseline(path, params, headers)
        if base is None or base.status is None:
            return []
        corpus: List[Tuple[str, dict]] = []
        for param, value in list(params.items()):
            for label, mutated in mutations(str(value)):
                if self.cases >= self.max_cases:
                    return corpus
                trial = dict(params)
                trial[param] = mutated
                resp = self._request(path, trial, headers)
                if resp is None or resp.status is None:
                    continue
                signature = _signature(resp)
                is_new = signature not in self._seen_signatures
                if is_new:
                    self._seen_signatures.add(signature)
                    if round_no == 1 and resp.status not in (400, 404, 422):
                        corpus.append((path, trial))
                anomaly = self._anomaly(base, resp)
                if anomaly:
                    check, severity, why = anomaly
                    target = f"{path}?{param} [{label}]"
                    self._candidate(
                        check, severity,
                        f"Anomalia por mutação em {path} ({param})",
                        target,
                        f"Mutação {label} no parâmetro {param}: {why}. "
                        "Comportamento não previsto pela entrada-semente — "
                        "candidato a falha nova, confirme a causa raiz.",
                        (resp.body or "")[:300],
                        "Valide tipo/faixa do parâmetro no servidor e "
                        "responda erro genérico (400) sem detalhe interno.",
                        replay=(path, trial, headers,
                                lambda b, r: self._anomaly(b, r) is not None,
                                base))
        return corpus

    # -- hipóteses de lógica ------------------------------------------
    def _logic_from_seed(self, path: str, params: dict,
                         headers: Optional[dict] = None) -> None:
        base = self._baseline(path, params, headers)
        if base is None or base.status is None:
            return
        for param, value in list(params.items()):
            text = str(value)
            # Valor negativo/zero em parâmetro numérico de negócio
            if NUMERIC_PARAM.search(param) or text.lstrip("-").isdigit():
                for bad in ("-2", "0"):
                    trial = dict(params); trial[param] = bad
                    resp = self._request(path, trial, headers)
                    if resp and resp.status == 200 and re.search(
                            r"-\d", resp.body or "") and bad == "-2":
                        self._candidate(
                            "valor-negativo", "alta",
                            f"Valor negativo aceito em {path} ({param})",
                            f"{path}?{param}=-2",
                            "Quantidade/valor negativo gerou resultado "
                            "negativo com HTTP 200 — hipótese clássica de "
                            "crédito indevido/desconto invertido.",
                            (resp.body or "")[:300],
                            "Valide faixa (mínimo/máximo) no servidor; "
                            "rejeite negativo/zero onde não fizer sentido.",
                            replay=(path, trial, headers,
                                    lambda b, r: r.status == 200 and
                                    bool(re.search(r"-\d", r.body or "")),
                                    base))
                        break
            # ID sequencial enumerável
            if ID_PARAM.search(param) and text.isdigit():
                hits = []
                for delta in (1, -1):
                    neighbour = int(text) + delta
                    if neighbour < 0:
                        continue
                    trial = dict(params); trial[param] = str(neighbour)
                    resp = self._request(path, trial, headers)
                    if resp and resp.status == 200 and \
                            str(neighbour) in (resp.body or "") and \
                            resp.body != base.body:
                        hits.append(neighbour)
                if hits:
                    self._candidate(
                        "id-sequencial", "media",
                        f"ID sequencial enumerável em {path} ({param})",
                        f"{path}?{param}={text}±1",
                        f"IDs vizinhos {hits} responderam 200 com "
                        "conteúdo próprio — enumeração trivial; confirme "
                        "se há checagem de dono (BOLA) por trás.",
                        (base.body or "")[:200],
                        "Checagem de dono no servidor em toda leitura; "
                        "IDs imprevisíveis como defesa extra.",
                        replay=None)
            # Troca de tenant
            if TENANT_PARAM.search(param):
                swapped = str(int(text) + 1) if text.isdigit() else text + "-outro"
                trial = dict(params); trial[param] = swapped
                resp = self._request(path, trial, headers)
                if resp and resp.status == 200 and \
                        similarity(base.body, resp.body) < 0.9:
                    self._candidate(
                        "troca-tenant", "alta",
                        f"Troca de tenant aceita em {path} ({param})",
                        f"{path}?{param}={swapped}",
                        "Alterar o identificador de tenant/empresa "
                        "retornou dados de outro contexto com HTTP 200.",
                        (resp.body or "")[:300],
                        "Derive o tenant da sessão autenticada, nunca de "
                        "parâmetro do cliente.",
                        replay=(path, trial, headers,
                                lambda b, r: r.status == 200 and
                                similarity(b.body, r.body) < 0.9, base))

    def _sequential_path(self, path: str, params: dict,
                         headers: Optional[dict] = None) -> None:
        """ID numérico no caminho: /pedidos/1001 -> testa 1002/1000."""
        match = re.search(r"/(\d+)(?=/|$)", path)
        if not match:
            return
        base = self._baseline(path, params, headers)
        if base is None or base.status != 200:
            return
        value = int(match.group(1))
        hits = []
        for delta in (1, -1):
            neighbour = value + delta
            if neighbour < 0:
                continue
            neighbour_path = path[:match.start(1)] + str(neighbour) + \
                path[match.end(1):]
            resp = self._request(neighbour_path, params, headers)
            if resp and resp.status == 200 and \
                    str(neighbour) in (resp.body or "") and \
                    resp.body != base.body:
                hits.append(neighbour)
        if hits:
            self._candidate(
                "id-sequencial", "media",
                f"ID sequencial enumerável em {path}",
                f"{path} (±1)",
                f"IDs vizinhos no caminho {hits} responderam 200 com "
                "conteúdo próprio — enumeração trivial; confirme se há "
                "checagem de dono (BOLA) por trás.",
                (base.body or "")[:200],
                "Checagem de dono no servidor em toda leitura; IDs "
                "imprevisíveis como defesa extra.",
                replay=None)

    def _differential(self, path: str, params: dict) -> None:
        if len(self.identities) < 2:
            return
        responses = {}
        for name, role, headers in self.identities:
            resp = self._request(path, params, headers)
            if resp is not None:
                responses[name] = (role, resp)
        anon = next((r for role, r in responses.values()
                     if role in ("anonymous", "anon")), None)
        auth = next((r for role, r in responses.values()
                     if role not in ("anonymous", "anon")
                     and r.status == 200), None)
        if anon is None or auth is None:
            return
        if anon.status == 200 and similarity(anon.body, auth.body) > 0.85:
            keys = set()
            try:
                parsed = json.loads(anon.body or "")
                if isinstance(parsed, dict):
                    keys = {str(k).lower() for k in parsed}
            except (ValueError, TypeError):
                pass
            sensitive = keys & SENSITIVE_KEYS
            if sensitive:
                self._candidate(
                    "diferencial-papeis", "alta",
                    f"Anônimo recebe o mesmo conteúdo sensível em {path}",
                    path,
                    "Análise diferencial: sem autenticação, a resposta "
                    f"é equivalente à autenticada e expõe {sorted(sensitive)}.",
                    (anon.body or "")[:300],
                    "Exija autenticação/autorização no servidor para "
                    "conteúdo sensível; não confie no cliente esconder.",
                    replay=None)

    def _declared_logic(self, targets: List[dict]) -> None:
        for target in targets or []:
            kind = str(target.get("kind", "")).lower()
            path = str(target.get("path", ""))
            params = {str(k): str(v) for k, v in
                      (target.get("params") or {}).items()}
            method = str(target.get("method", "GET")).upper()
            if kind not in ("reuso", "race") or not path.startswith("/"):
                continue
            if not self.aggressive:
                self.skipped.append(
                    f"{kind} em {path}: pulado no modo seguro "
                    "(exige --aggressive e escopo que permita)")
                continue
            if method not in ("GET", "POST"):
                continue
            data = params if method == "POST" else None
            query = {} if method == "POST" else params
            if kind == "reuso":
                first = self._request(path, query, method=method, data=data)
                second = self._request(path, query, method=method, data=data)
                if first and second and first.status and second.status \
                        and first.status < 300 and second.status < 300:
                    self._candidate(
                        "reuso", "alta",
                        f"Reuso aceito em {path}",
                        path,
                        "A mesma operação (cupom/token/resgate) foi "
                        "aceita duas vezes seguidas com sucesso — "
                        "hipótese de uso único não enforced.",
                        (second.body or "")[:300],
                        "Marque o cupom/token como consumido de forma "
                        "atômica na primeira utilização.",
                        replay=None)
            else:  # race leve, paralelismo limitado
                parallel = min(int(target.get("parallel", 5)), 10)
                self.cases += parallel
                if self.cases > self.max_cases:
                    continue
                race_url = (self.base_url + path + "?" +
                            urllib.parse.urlencode(query))

                def _race(_):
                    # Disparo simultâneo de verdade: sem o espaçamento
                    # do rate-limit (senão vira sequencial e não testa
                    # race). Orçamento/tetos continuam valendo.
                    try:
                        return self.fetch_url(
                            race_url, method, data=data, headers={},
                            paced=False)
                    except TypeError:
                        return self.fetch_url(
                            race_url, method, data=data, headers={})

                with ThreadPoolExecutor(max_workers=parallel) as pool:
                    results = list(pool.map(_race, range(parallel)))
                successes = [r for r in results
                             if r.status and r.status < 300]
                if len(successes) > 1:
                    self._candidate(
                        "race-condition", "alta",
                        f"Race condition provável em {path}",
                        path,
                        f"{len(successes)} de {parallel} requisições "
                        "paralelas tiveram sucesso numa operação que "
                        "deveria ser única (estoque/saldo/resgate).",
                        (successes[0].body or "")[:300],
                        "Operação atômica no banco (UPDATE ... WHERE "
                        "estoque>0) ou lock por recurso; idempotência.",
                        replay=None)

    # -- triagem --------------------------------------------------------
    def _triage(self) -> List[Finding]:
        findings = []
        for cand in self._candidates.values():
            confidence = "provavel"
            replay = cand.get("replay")
            if replay:
                path, params, headers, predicate, base = replay
                resp = self._request(path, params, headers)
                if resp is not None and predicate(base, resp):
                    confidence = "confirmado"
                elif resp is not None:
                    continue  # não reproduziu: descarta (anti falso positivo)
            findings.append(Finding(
                module="hunter", check=cand["check"],
                severity=cand["severity"], title=cand["title"],
                target=cand["target"], detail=cand["detail"],
                evidence=cand["evidence"],
                remediation=cand["remediation"], confidence=confidence))
        return findings

    def run(self, seeds: List[dict],
            logic_targets: Optional[List[dict]] = None) -> List[Finding]:
        headers = next((h for _, role, h in self.identities
                        if role not in ("anonymous", "anon") and h), None)
        corpus: List[Tuple[str, dict]] = []
        for seed in seeds or []:
            path = str(seed.get("path", ""))
            params = {str(k): str(v) for k, v in
                      (seed.get("params") or {}).items()}
            if not path.startswith("/") or not params:
                continue
            corpus += self._fuzz_seed(path, params, headers=headers)
            self._logic_from_seed(path, params, headers=headers)
            self._sequential_path(path, params, headers=headers)
            self._differential(path, params)
        # Corpus evolui: entradas com assinatura nova são mutadas de novo.
        self.rng.shuffle(corpus)
        for path, params in corpus[:5]:
            if self.cases >= self.max_cases:
                break
            self._fuzz_seed(path, params, round_no=2, headers=headers)
        self._declared_logic(logic_targets or [])
        return self._triage()
