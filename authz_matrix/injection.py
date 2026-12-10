"""Módulo de injeção: XSS, SQLi, SSTI, traversal/LFI, redirect, SSRF, CMDi.

Técnicas consagradas (as mesmas famílias de checks do Burp Scanner, ZAP e
Nuclei), reimplementadas do zero com payloads de *prova*, não de destruição:

- XSS refletido: marcador único com caracteres de quebra de contexto;
  achado só se voltar SEM codificação (contexto HTML/atributo/JS).
- SQLi: erro (assinaturas de banco), booleano (verdadeiro≈baseline,
  falso≠baseline) e tempo (SLEEP curto, com confirmação em replay).
- SSTI: produto de dois números aleatórios em sintaxes de template.
- Path traversal/LFI: leitura de arquivo-assinatura (``/etc/passwd``).
- Open redirect: parâmetro de destino apontando para host controlado.
- SSRF: SOMENTE para destinos da allowlist que o operador fornecer
  (servidor dele, com marcador) — nunca metadados de nuvem por padrão.
- Command injection: ``echo`` de marcador e ``sleep`` curto (prova, sem
  shell reverso, sem escrita).
- CRLF/header injection: header de marcador injetado via %0d%0a.

Nada aqui escreve, apaga, faz brute force ou DoS. GET por padrão; POST só
em alvo explicitamente configurado pelo operador. Tudo atrás do
``--authorized`` e do orçamento de requisições da CLI.
"""

from __future__ import annotations

import re
import secrets
import urllib.parse
from typing import Callable, Dict, List, Optional

from .core import Response, redact, similarity
from .findings import Finding

# fetch(url, method, data) -> Response (com .elapsed e .location_full)
Fetch = Callable[[str, str, Optional[Dict[str, str]]], Response]

MAX_TARGETS = 20
MAX_PARAMS = 10
SLEEP_SECONDS = 2

SQL_ERRORS = [
    re.compile(p, re.I) for p in (
        r"you have an error in your sql syntax",
        r"warning: mysql", r"mysqli?_[a-z_]+\(\)",
        r"postgresql.*error", r"pg_query\(\)", r"psql: error",
        r"sqlite3?\.operationalerror", r"sqlite error",
        r"microsoft ole db.*sql server", r"unclosed quotation mark",
        r"ora-\d{5}", r"oracle.*error",
        r"sqlstate\[", r"syntax error at or near",
        r"quoted string not properly terminated",
        r"invalid input syntax for",
    )
]
REDIRECT_PARAMS = {"url", "next", "redirect", "redirect_uri", "return",
                   "returnurl", "return_url", "callback", "continue",
                   "dest", "destination", "goto", "target", "rurl", "out"}
SSRF_PARAMS = REDIRECT_PARAMS | {"uri", "link", "src", "source", "feed",
                                 "host", "domain", "fetch", "proxy", "image",
                                 "img", "avatar", "webhook"}
FILE_PARAMS = {"file", "filename", "path", "page", "template", "include",
               "download", "doc", "document", "name", "view", "load",
               "read", "dir", "folder", "lang", "locale"}


def _build_url(base_url: str, path: str, params: Dict[str, str]) -> str:
    query = urllib.parse.urlencode(params)
    return base_url.rstrip("/") + path + (("?" + query) if query else "")


def _context(body: str, marker: str) -> str:
    idx = body.find(marker)
    if idx < 0:
        return ""
    window = body[max(0, idx - 300):idx].lower()
    if "<script" in window and "</script" not in window.rsplit("<script", 1)[-1]:
        return "JavaScript"
    tail = window[-120:]
    if re.search(r"=\s*[\"'][^\"']*$", tail):
        return "atributo HTML"
    return "HTML"


class Injector:
    def __init__(self, base_url: str, fetch: Fetch,
                 ssrf_allowlist: Optional[List[dict]] = None,
                 checks: Optional[List[str]] = None):
        self.base_url = base_url.rstrip("/")
        self.fetch = fetch
        self.ssrf_allowlist = ssrf_allowlist or []
        self.checks = set(checks or ["xss", "sqli", "ssti", "traversal",
                                     "redirect", "ssrf", "cmdi", "crlf"])
        self.token = secrets.token_hex(4)

    def _request(self, target: dict, params: Dict[str, str]) -> Response:
        method = str(target.get("method", "GET")).upper()
        if method == "POST":
            url = self.base_url + target["path"]
            return self.fetch(url, "POST", params)
        return self.fetch(_build_url(self.base_url, target["path"], params),
                          "GET", None)

    def _finding(self, check, severity, title, target, param, detail,
                 evidence="", remediation=""):
        return Finding("injection", check, severity, title,
                       f"{target['path']}?{param}=", detail,
                       evidence=redact(evidence), remediation=remediation)

    # -- checks individuais -------------------------------------------------
    def check_xss(self, target, param, params, baseline):
        marker = f"amx{self.token}"
        for payload in (f'"><{marker}>', f"'<{marker}>", f"<{marker}>"):
            resp = self._request(target, {**params, param: payload})
            if resp.status and f"<{marker}>" in (resp.body or ""):
                context = _context(resp.body, marker)
                return [self._finding(
                    "xss-refletido", "alta",
                    f"XSS refletido em {target['path']} ({param})",
                    target, param,
                    f"O payload voltou sem codificação no contexto "
                    f"{context}: quebra de contexto confirmada com marcador "
                    "inofensivo (sem executar script no navegador da vítima).",
                    evidence=f"payload {payload} refletido cru",
                    remediation="Codifique a saída conforme o contexto "
                                "(HTML/atributo/JS) e aplique CSP. "
                                "Nunca reflita entrada sem encoding.")]
        return []

    def check_sqli(self, target, param, params, baseline):
        value = params[param]
        findings = []
        # 1) Erro
        for payload in (value + "'", value + '"', value + "')"):
            resp = self._request(target, {**params, param: payload})
            body = resp.body or ""
            if any(p.search(body) for p in SQL_ERRORS) and not any(
                    p.search(baseline.body or "") for p in SQL_ERRORS):
                findings.append(self._finding(
                    "sqli-erro", "critica",
                    f"SQL injection (erro) em {target['path']} ({param})",
                    target, param,
                    "Uma aspa no parâmetro fez o banco devolver erro de "
                    "sintaxe SQL — entrada concatenada na query.",
                    evidence=body[:300],
                    remediation="Use consultas parametrizadas (prepared "
                                "statements) em 100% das queries; nunca "
                                "concatene entrada em SQL."))
                return findings
        # 2) Booleano
        pairs = [(f"{value} AND 1=1", f"{value} AND 1=2"),
                 (f"{value}' AND '1'='1", f"{value}' AND '1'='2")]
        for true_payload, false_payload in pairs:
            resp_true = self._request(target, {**params, param: true_payload})
            resp_false = self._request(target, {**params, param: false_payload})
            sim_true = similarity(baseline.body, resp_true.body)
            sim_false = similarity(baseline.body, resp_false.body)
            len_ratio = (len(resp_false.body or "") /
                         max(1, len(baseline.body or "")))
            if sim_true >= 0.9 and (sim_false <= 0.7 or len_ratio < 0.6
                                    or resp_false.status != baseline.status):
                findings.append(self._finding(
                    "sqli-booleano", "critica",
                    f"SQL injection (booleano) em {target['path']} ({param})",
                    target, param,
                    f"Condição verdadeira responde como o baseline "
                    f"(similaridade {sim_true:.2f}) e a falsa muda a "
                    f"resposta ({sim_false:.2f}): a query obedece ao "
                    "parâmetro.",
                    evidence=f"{true_payload} ≈ baseline; "
                             f"{false_payload} ≠ baseline",
                    remediation="Use consultas parametrizadas (prepared "
                                "statements); valide tipo/formato do "
                                "parâmetro no servidor."))
                return findings
        # 3) Tempo (com replay de confirmação)
        if baseline.elapsed < 1.0:
            for payload in (f"{value} AND SLEEP({SLEEP_SECONDS})",
                            f"{value}'; SELECT pg_sleep({SLEEP_SECONDS})--",
                            f"{value}; WAITFOR DELAY '0:0:{SLEEP_SECONDS}'--"):
                resp = self._request(target, {**params, param: payload})
                if resp.elapsed >= SLEEP_SECONDS - 0.3:
                    confirm = self._request(target, {**params, param: payload})
                    if confirm.elapsed >= SLEEP_SECONDS - 0.3:
                        findings.append(self._finding(
                            "sqli-tempo", "critica",
                            f"SQL injection (tempo) em {target['path']} ({param})",
                            target, param,
                            f"A resposta atrasou ~{resp.elapsed:.1f}s com "
                            f"SLEEP({SLEEP_SECONDS}) e repetiu no replay "
                            f"(baseline {baseline.elapsed:.2f}s).",
                            evidence=payload,
                            remediation="Use consultas parametrizadas "
                                        "(prepared statements)."))
                        return findings
        return findings

    def check_ssti(self, target, param, params, baseline):
        a, b = 13, 17
        product = str(a * b)
        if product in (baseline.body or ""):
            a, b, product = 19, 23, str(19 * 23)
        for template in ("{{" + f"{a}*{b}" + "}}", "${" + f"{a}*{b}" + "}",
                         "<%= " + f"{a}*{b}" + " %>", "#{" + f"{a}*{b}" + "}"):
            resp = self._request(target, {**params, param: template})
            body = resp.body or ""
            if product in body and template not in body:
                return [self._finding(
                    "ssti", "critica",
                    f"SSTI em {target['path']} ({param})", target, param,
                    f"O template {template} foi avaliado pelo servidor "
                    f"(respondeu {product}): injeção em motor de templates, "
                    "caminho clássico para RCE.",
                    evidence=f"{template} -> {product}",
                    remediation="Nunca monte template com entrada do "
                                "usuário; passe dados como variáveis e use "
                                "sandbox do motor.")]
        return []

    def check_traversal(self, target, param, params, baseline):
        if param.lower() not in FILE_PARAMS:
            return []
        payloads = ("../../etc/passwd", "../../../etc/passwd",
                    "....//....//etc/passwd", "..%2f..%2fetc%2fpasswd",
                    "/etc/passwd", "..\\..\\windows\\win.ini")
        for payload in payloads:
            resp = self._request(target, {**params, param: payload})
            body = resp.body or ""
            if re.search(r"root:[^:]*:0:0:", body) or "[extensions]" in body:
                return [self._finding(
                    "path-traversal", "alta",
                    f"Path traversal/LFI em {target['path']} ({param})",
                    target, param,
                    "O parâmetro de arquivo leu arquivo fora do diretório "
                    "esperado (assinatura de /etc/passwd ou win.ini na "
                    "resposta).",
                    evidence=payload,
                    remediation="Resolva o caminho final e exija que ele "
                                "fique dentro do diretório permitido "
                                "(allowlist de arquivos, sem concatenar "
                                "entrada em path).")]
        return []

    def check_redirect(self, target, param, params, baseline):
        if param.lower() not in REDIRECT_PARAMS:
            return []
        marker_host = "example.org"
        for payload in (f"https://{marker_host}/amx{self.token}",
                        f"//{marker_host}/amx{self.token}"):
            resp = self._request(target, {**params, param: payload})
            location = resp.location_full or ""
            host = urllib.parse.urlparse(location).hostname or ""
            if resp.status in (301, 302, 303, 307, 308) and host == marker_host:
                return [self._finding(
                    "open-redirect", "media",
                    f"Open redirect em {target['path']} ({param})",
                    target, param,
                    f"O parâmetro controla o destino do redirect "
                    f"(Location: {location}): phishing com domínio "
                    "confiável.",
                    evidence=f"Location: {location}",
                    remediation="Allowlist de destinos relativos/internos; "
                                "nunca redirecione para URL arbitrária da "
                                "entrada.")]
        return []

    def check_ssrf(self, target, param, params, baseline):
        if param.lower() not in SSRF_PARAMS or not self.ssrf_allowlist:
            return []
        for entry in self.ssrf_allowlist:
            url, marker = entry.get("url", ""), entry.get("marker", "")
            if not url or not marker:
                continue
            resp = self._request(target, {**params, param: url})
            if marker in (resp.body or ""):
                return [self._finding(
                    "ssrf", "alta",
                    f"SSRF em {target['path']} ({param})", target, param,
                    "O servidor buscou a URL da allowlist de teste e "
                    "devolveu o marcador: ele faz requisições para "
                    "destinos controlados pela entrada.",
                    evidence=f"destino de teste {url} -> marcador presente",
                    remediation="Allowlist de hosts/esquemas, bloqueio de "
                                "IPs privados/metadados e timeout curto "
                                "em qualquer fetch server-side.")]
        return []

    def check_cmdi(self, target, param, params, baseline):
        marker = f"amx{self.token}"
        for payload in (f"{params[param]}; echo {marker}",
                        f"{params[param]} | echo {marker}",
                        f"$({ 'echo ' + marker })"):
            resp = self._request(target, {**params, param: payload})
            body = resp.body or ""
            # Marcador sozinho numa linha = saída do comando, não reflexão.
            if re.search(rf"(?m)^\s*{marker}\s*$", body):
                return [self._finding(
                    "command-injection", "critica",
                    f"Command injection em {target['path']} ({param})",
                    target, param,
                    "O marcador voltou como saída de comando executado no "
                    "servidor (echo), não como reflexão da entrada.",
                    evidence=payload,
                    remediation="Não monte comando de shell com entrada; "
                                "use APIs/bibliotecas e, se inevitável, "
                                "argv sem shell + allowlist.")]
        if baseline.elapsed < 1.0:
            payload = f"{params[param]}; sleep {SLEEP_SECONDS}"
            resp = self._request(target, {**params, param: payload})
            if resp.elapsed >= SLEEP_SECONDS - 0.3:
                confirm = self._request(target, {**params, param: payload})
                if confirm.elapsed >= SLEEP_SECONDS - 0.3:
                    return [self._finding(
                        "command-injection", "critica",
                        f"Command injection (tempo) em {target['path']} ({param})",
                        target, param,
                        f"A resposta atrasou ~{resp.elapsed:.1f}s com "
                        f"'sleep {SLEEP_SECONDS}' e repetiu no replay.",
                        evidence=payload,
                        remediation="Não monte comando de shell com "
                                    "entrada; use APIs sem shell.")]
        return []

    def check_crlf(self, target, param, params, baseline):
        header = f"x-amx-{self.token}"
        payload = f"{params[param]}%0d%0a{header}:%20injetado"
        # urlencode codificaria o %; montamos a query manualmente aqui.
        if str(target.get("method", "GET")).upper() == "POST":
            return []
        query_parts = []
        for key, value in params.items():
            if key == param:
                query_parts.append(f"{key}={payload}")
            else:
                query_parts.append(
                    f"{key}={urllib.parse.quote(str(value))}")
        url = self.base_url + target["path"] + "?" + "&".join(query_parts)
        resp = self.fetch(url, "GET", None)
        if header in (resp.headers or {}):
            return [self._finding(
                "crlf", "media",
                f"CRLF/header injection em {target['path']} ({param})",
                target, param,
                "Quebra de linha da entrada virou header de resposta: "
                "cache poisoning e splitting de resposta possíveis.",
                evidence=f"{header}: injetado",
                remediation="Remova CR/LF de qualquer valor que vá para "
                            "headers/redirects.")]
        return []

    # -- orquestração -------------------------------------------------------
    def run_target(self, target: dict) -> List[Finding]:
        params = {str(k): str(v) for k, v in (target.get("params") or {}).items()}
        if not params:
            raise ValueError(f"alvo de injeção {target.get('path')} sem params")
        if len(params) > MAX_PARAMS:
            raise ValueError(f"máximo de {MAX_PARAMS} parâmetros por alvo")
        baseline = self._request(target, params)
        findings: List[Finding] = []
        runners = [("xss", self.check_xss), ("sqli", self.check_sqli),
                   ("ssti", self.check_ssti),
                   ("traversal", self.check_traversal),
                   ("redirect", self.check_redirect),
                   ("ssrf", self.check_ssrf), ("cmdi", self.check_cmdi),
                   ("crlf", self.check_crlf)]
        for param in params:
            for name, runner in runners:
                if name in self.checks:
                    findings.extend(runner(target, param, params, baseline))
        return findings

    def run(self, targets: List[dict]) -> List[Finding]:
        if len(targets) > MAX_TARGETS:
            raise ValueError(f"máximo de {MAX_TARGETS} alvos de injeção")
        findings: List[Finding] = []
        for target in targets:
            findings.extend(self.run_target(target))
        return findings
