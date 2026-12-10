"""Fuzzing: descoberta de conteúdo e de parâmetros.

Mesmo princípio do ffuf/gobuster/dirsearch, reimplementado do zero:

- Descoberta de conteúdo com wordlist embutida (caminhos que vazam em
  pentest real: .git, .env, backup, actuator, painel admin...), com
  detecção de catch-all/SPA: pedimos um caminho aleatório primeiro e só
  reportamos o que difere de verdade dessa linha de base — sem isso, todo
  site SPA vira "tudo exposto" (falso positivo clássico).
- Fuzzing de parâmetros: adiciona parâmetros comuns com marcador e observa
  reflexão, erro ou mudança relevante de resposta (parâmetro oculto que
  muda comportamento é superfície de ataque).
- Throttling e teto de requisições vêm do orçamento da CLI; aqui há ainda
  teto próprio de caminhos por execução.
"""

from __future__ import annotations

import re
import secrets
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Callable, Dict, List, Optional

from .core import Response, redact, similarity
from .findings import Finding

Fetch = Callable[[str, str, Optional[Dict[str, str]]], Response]
WORDLIST_PATH = Path(__file__).parent / "data" / "wordlist.txt"
MAX_PATHS = 600
MAX_PARAM_CANDIDATES = 80
MAX_WORKERS = 20


def _parallel(items, fn, workers):
    """Mapa paralelo com teto; ordem preservada. O rate-limit global
    (CLI) continua valendo — paralelismo não fura o teto de req/s."""
    workers = max(1, min(int(workers or 1), MAX_WORKERS))
    if workers == 1 or len(items) <= 1:
        return [fn(item) for item in items]
    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(fn, items))

# Severidade por tipo de caminho descoberto.
_CRITICAL_HINTS = (".env", ".git", "backup", ".sql", "id_rsa", "credentials",
                   "private.key", "server.key", "dump", "wp-config")
_HIGH_HINTS = ("actuator/env", "phpinfo", "debug", "adminer", "phpmyadmin",
               "jolokia", "eval-stdin", "shell", "console", "manager/html")
_MEDIUM_HINTS = ("admin", "login", "swagger", "openapi", "graphql",
                 "metrics", "server-status", "actuator", "jenkins",
                 "grafana", "kibana", "upload", "internal", "private")

PARAM_CANDIDATES = [
    "id", "user_id", "userid", "account_id", "tenant_id", "org_id",
    "admin", "debug", "test", "dev", "preview", "draft", "internal",
    "role", "is_admin", "isAdmin", "permission", "level", "type",
    "format", "output", "callback", "jsonp", "redirect", "next", "url",
    "return", "file", "path", "page", "template", "include", "lang",
    "sort", "order", "filter", "search", "q", "query", "limit", "offset",
    "fields", "expand", "verbose", "raw", "export", "download", "token",
    "api_key", "key", "auth", "session", "ref", "source", "campaign",
    "version", "v", "locale", "currency", "price", "amount", "discount",
    "coupon", "status", "state", "action", "cmd", "command", "exec",
    "func", "method", "view", "mode", "theme", "config", "settings",
]


def load_wordlist(path: Optional[str] = None) -> List[str]:
    text = Path(path or WORDLIST_PATH).read_text(encoding="utf-8")
    words = [line.strip().lstrip("/") for line in text.splitlines()
             if line.strip() and not line.strip().startswith("#")]
    return words[:MAX_PATHS]


def _severity_for(path: str) -> str:
    lowered = path.lower()
    if any(hint in lowered for hint in _CRITICAL_HINTS):
        return "critica"
    if any(hint in lowered for hint in _HIGH_HINTS):
        return "alta"
    if any(hint in lowered for hint in _MEDIUM_HINTS):
        return "media"
    return "baixa"


def discover_content(base_url: str, fetch: Fetch,
                     wordlist: Optional[List[str]] = None,
                     workers: int = 1) -> List[Finding]:
    base = base_url.rstrip("/")
    words = (wordlist if wordlist is not None else load_wordlist())[:MAX_PATHS]
    # Linha de base catch-all: caminho que certamente não existe.
    probe = f"/amx-nao-existe-{secrets.token_hex(6)}"
    baseline = fetch(base + probe, "GET", None)
    findings: List[Finding] = []
    responses = _parallel(
        words, lambda w: fetch(f"{base}/{w}", "GET", None), workers)
    for word, resp in zip(words, responses):
        if resp.status is None or resp.status in (404, 410):
            continue
        # Catch-all/SPA: mesmo status e corpo ~igual ao inexistente.
        if resp.status == baseline.status and baseline.status == 200:
            if similarity(baseline.body, resp.body) >= 0.9:
                continue
        if resp.status in (401, 403):
            findings.append(Finding(
                "fuzz", "conteudo-protegido", "info",
                f"Caminho existe mas está protegido: /{word}",
                f"/{word}",
                f"HTTP {resp.status}: o recurso existe e exige "
                "autenticação/autorização (bom sinal, registrado para "
                "inventário).",
                evidence=f"HTTP {resp.status}"))
            continue
        if resp.status and 200 <= resp.status < 400:
            findings.append(Finding(
                "fuzz", "conteudo-descoberto", _severity_for(word),
                f"Conteúdo descoberto: /{word}", f"/{word}",
                f"HTTP {resp.status} com {len(resp.body or '')} bytes, "
                "diferente da linha de base de caminho inexistente.",
                evidence=redact(resp.body or "", 200),
                remediation="Remova o arquivo/rota do ambiente público ou "
                            "proteja com autenticação e allowlist de rede."))
    return findings


def fuzz_parameters(base_url: str, path: str, fetch: Fetch,
                    base_params: Optional[Dict[str, str]] = None,
                    candidates: Optional[List[str]] = None,
                    workers: int = 1) -> List[Finding]:
    import urllib.parse
    base = base_url.rstrip("/")
    params = dict(base_params or {})
    marker = f"amx{secrets.token_hex(4)}"

    def request(extra: Dict[str, str]) -> Response:
        query = urllib.parse.urlencode({**params, **extra})
        return fetch(base + path + (("?" + query) if query else ""), "GET", None)

    baseline = request({})
    findings: List[Finding] = []
    names = [n for n in (candidates or PARAM_CANDIDATES)[:MAX_PARAM_CANDIDATES]
             if n not in params]
    responses = _parallel(names, lambda n: request({n: marker}), workers)
    for name, resp in zip(names, responses):
        body = resp.body or ""
        reflected = marker in body and marker not in (baseline.body or "")
        changed = (resp.status != baseline.status
                   or similarity(baseline.body, body) < 0.85)
        error = bool(re.search(r"(?i)(exception|stack trace|traceback|"
                               r"syntax error|undefined|fatal error)", body)) \
            and not re.search(r"(?i)(exception|stack trace|traceback)",
                              baseline.body or "")
        if reflected or error or changed:
            reasons = []
            if reflected:
                reasons.append("marcador refletido")
            if error:
                reasons.append("erro novo na resposta")
            if changed and not reflected:
                reasons.append(f"resposta mudou (HTTP {baseline.status}→"
                               f"{resp.status})")
            findings.append(Finding(
                "fuzz", "parametro-oculto",
                "media" if (reflected or error) else "baixa",
                f"Parâmetro influencia a resposta: {path}?{name}=",
                f"{path}?{name}=",
                "Parâmetro não documentado altera o comportamento: "
                + "; ".join(reasons) + ". Superfície para injeção/IDOR/"
                "bypass — teste manualmente com o módulo de injeção.",
                evidence=redact(body, 200),
                remediation="Ignore parâmetros desconhecidos e valide/"
                            "documente os aceitos (allowlist).",
                confidence="provavel"))
    return findings
