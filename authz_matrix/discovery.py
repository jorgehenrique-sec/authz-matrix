"""Descoberta de superfície: crawler same-origin + endpoints em JS.

Inspirado no fluxo katana/ZAP (spider + JS crawl + known-files), sem
browser headless e sem dependências: segue links/formulários GET do HTML,
``robots.txt``/``sitemap.xml`` e extrai rotas de bundles JavaScript
(fetch/axios/XHR/WebSocket/strings de caminho). Nunca sai da origem,
nunca submete formulário e evita rotas com efeito colateral óbvio
(logout/delete/...). Os endpoints com parâmetros alimentam os módulos
injection/hunter/advanced — é o elo que faltava entre "scan em um
comando" e a superfície real da aplicação.

Também sinaliza, sem expor valor: segredo provável em JS e source map
público (código-fonte original reconstruível).
"""

from __future__ import annotations

import re
import urllib.parse
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Callable, Dict, List, Set

from .core import Response, redact
from .findings import Finding

MAX_PAGES_HARD = 200
MAX_DEPTH_HARD = 3
MAX_JS_HARD = 50
# GET com efeito colateral conhecido: crawler não clica nisso.
_DANGEROUS = re.compile(
    r"(?i)/(logout|logoff|signout|delete|remove|destroy|unsubscribe|"
    r"cancel|revoke|reset|purge|drop)(/|$|\?)")
_STATIC_EXT = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".css",
               ".woff", ".woff2", ".ttf", ".pdf", ".zip", ".mp4", ".webp")
_JS_EXT = (".js", ".mjs")

# Rotas dentro de JS: fetch/axios/$.ajax/WebSocket e strings "/api/...".
_JS_CALL = re.compile(
    r"""(?:fetch|axios(?:\.\w+)?|\$\.(?:get|post|ajax)|new\s+WebSocket|"""
    r"""XMLHttpRequest)[^\n]{0,80}?['"`]([^'"`\s]{2,300})['"`]""")
_JS_PATH = re.compile(r"""['"`](/(?:api|v\d+|graphql|rest|auth|oauth|"""
                      r"""admin|users?|account)[^'"`\s<>]{0,200})['"`]""")
_SOURCE_MAP = re.compile(r"sourceMappingURL=([^\s'\"*]+)")

# Segredos prováveis em JS público: só o TIPO vai ao relatório.
_SECRET_PATTERNS = [
    ("chave AWS (AKIA)", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("chave Google API", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("token GitHub", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("token Slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("chave privada PEM", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")),
    ("segredo em atribuição", re.compile(
        r"(?i)(?:api[_-]?key|client[_-]?secret|access[_-]?token|password)"
        r"\s*[:=]\s*['\"][A-Za-z0-9._~+/=-]{16,}['\"]")),
]


@dataclass
class CrawlResult:
    pages: List[str] = field(default_factory=list)        # caminhos visitados
    endpoints: List[str] = field(default_factory=list)    # caminhos descobertos
    js_files: List[str] = field(default_factory=list)
    websockets: List[str] = field(default_factory=list)
    forms: List[dict] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)

    def param_targets(self, limit: int = 10) -> List[dict]:
        """Endpoints com query -> alvos {path, params} p/ injection/hunter."""
        targets, seen = [], set()
        for path in self.endpoints:
            parsed = urllib.parse.urlparse(path)
            params = {k: v[0] for k, v in
                      urllib.parse.parse_qs(parsed.query).items()}
            if not params or parsed.path in seen:
                continue
            seen.add(parsed.path)
            targets.append({"path": parsed.path, "params": params})
            if len(targets) >= limit:
                break
        return targets


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: List[str] = []
        self.forms: List[dict] = []
        self._form = None

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        for key in ("href", "src", "action"):
            if attr.get(key):
                self.links.append(attr[key])
        if tag == "form":
            self._form = {"action": attr.get("action", ""),
                          "method": (attr.get("method") or "GET").upper(),
                          "inputs": []}
        elif tag == "input" and self._form is not None and attr.get("name"):
            self._form["inputs"].append(attr["name"])

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def extract_js_endpoints(source: str) -> List[str]:
    found: List[str] = []
    for pattern in (_JS_CALL, _JS_PATH):
        for match in pattern.findall(source or ""):
            url = match.strip()
            # Template literal com ${...}: mantém só até a interpolação.
            url = url.split("${")[0].rstrip("/")
            if url and url not in found:
                found.append(url)
    return found


def find_js_secrets(source: str) -> List[str]:
    """Tipos de segredo provável (valores nunca saem daqui)."""
    return [label for label, pattern in _SECRET_PATTERNS
            if pattern.search(source or "")]


def _same_origin_path(base: str, url: str, current: str) -> str:
    """URL absoluta/relativa -> caminho same-origin, ou '' se fora/lixo."""
    if not url or url.startswith(("#", "javascript:", "mailto:", "tel:",
                                   "data:", "blob:")):
        return ""
    joined = urllib.parse.urljoin(base + current, url)
    parsed_base = urllib.parse.urlparse(base)
    parsed = urllib.parse.urlparse(joined)
    if parsed.scheme not in ("http", "https"):
        return ""
    if (parsed.scheme, parsed.netloc) != (parsed_base.scheme,
                                           parsed_base.netloc):
        return ""
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    if _DANGEROUS.search(path):
        return ""
    return path


def crawl(base_url: str, fetch: Callable[..., Response],
          seeds: List[str] = None, max_pages: int = 50,
          max_depth: int = 2) -> CrawlResult:
    """Spider same-origin limitado. ``fetch(url, method, data, headers)``."""
    base = base_url.rstrip("/")
    max_pages = min(max(int(max_pages), 1), MAX_PAGES_HARD)
    max_depth = min(max(int(max_depth), 0), MAX_DEPTH_HARD)
    result = CrawlResult()
    seen: Set[str] = set()
    queue: List[tuple] = []
    for seed in (seeds or ["/"]):
        path = _same_origin_path(base, seed, "/")
        if path:
            queue.append((path, 0))
    queue += [("/robots.txt", 0), ("/sitemap.xml", 0)]
    js_queue: List[str] = []

    def note_endpoint(path: str) -> None:
        clean = path.split("#")[0]
        if clean and clean not in result.endpoints:
            result.endpoints.append(clean)

    while queue and len(result.pages) < max_pages:
        path, depth = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        resp = fetch(base + path, "GET", None, {})
        if resp.status is None or resp.status >= 400:
            continue
        result.pages.append(path)
        note_endpoint(path)
        body = resp.body or ""
        ctype = str((resp.headers or {}).get("content-type", ""))
        candidates: List[str] = []
        if path.endswith("/robots.txt"):
            candidates += re.findall(r"(?im)^(?:Disallow|Allow|Sitemap):\s*(\S+)",
                                     body)
        elif path.endswith("/sitemap.xml"):
            candidates += re.findall(r"<loc>([^<]+)</loc>", body)
        elif "html" in ctype or "<html" in body[:2000].lower() \
                or "<a " in body.lower():
            parser = _LinkParser()
            try:
                parser.feed(body)
            except Exception:
                pass
            candidates += parser.links
            for form in parser.forms:
                action = _same_origin_path(base, form["action"] or path, path)
                if action:
                    result.forms.append({**form, "action": action})
                    if form["method"] == "GET" and form["inputs"]:
                        query = "&".join(f"{name}=teste"
                                          for name in form["inputs"][:6])
                        note_endpoint(action.split("?")[0] + "?" + query)
            candidates += extract_js_endpoints(body)
        else:
            # JSON/texto: strings de caminho também são superfície.
            candidates += extract_js_endpoints(body)
        for candidate in candidates:
            found = _same_origin_path(base, candidate, path)
            if not found:
                continue
            note_endpoint(found)
            clean = found.split("?")[0].lower()
            if clean.endswith(_JS_EXT):
                if found not in js_queue and len(js_queue) < MAX_JS_HARD:
                    js_queue.append(found)
            elif clean.endswith(_STATIC_EXT):
                continue
            elif depth < max_depth and found not in seen:
                queue.append((found, depth + 1))

    for js_path in js_queue:
        resp = fetch(base + js_path, "GET", None, {})
        if resp.status is None or resp.status >= 400:
            continue
        result.js_files.append(js_path)
        source = resp.body or ""
        for url in extract_js_endpoints(source):
            if url.startswith(("ws://", "wss://")):
                if url not in result.websockets:
                    result.websockets.append(url)
                continue
            found = _same_origin_path(base, url, js_path)
            if found:
                note_endpoint(found)
        for label in find_js_secrets(source):
            result.findings.append(Finding(
                "crawl", "segredo-em-js", "alta",
                f"Segredo provável em JavaScript público ({label})",
                js_path,
                "Bundle público contém padrão de credencial. Quem abre "
                "o site baixa o arquivo — trate como vazado e rotacione.",
                evidence=f"tipo detectado: {label} (valor omitido)",
                remediation="Remova o segredo do front-end, rotacione a "
                            "credencial e mova a chamada para o back-end."))
        map_match = _SOURCE_MAP.search(source)
        if map_match:
            map_path = _same_origin_path(base, map_match.group(1), js_path)
            if map_path:
                resp_map = fetch(base + map_path, "GET", None, {})
                if resp_map.status == 200 and "sources" in (resp_map.body or ""):
                    result.findings.append(Finding(
                        "crawl", "source-map-publico", "media",
                        "Source map público expõe o código-fonte original",
                        map_path,
                        "O .map permite reconstruir o fonte (rotas, "
                        "comentários, lógica) a partir do bundle minificado.",
                        evidence=redact(resp_map.body[:200]),
                        remediation="Não publique source maps em produção "
                                    "ou restrinja o acesso a eles."))

    if result.websockets:
        result.findings.append(Finding(
            "crawl", "websocket-descoberto", "info",
            "Endpoints WebSocket descobertos no front-end",
            ", ".join(result.websockets[:5]),
            "WebSocket costuma escapar da matriz de autorização HTTP: "
            "confirme autenticação no handshake e autorização por "
            "mensagem/canal (IDOR em tempo real).",
            remediation="Valide origem e token no upgrade e autorize "
                        "cada assinatura/mensagem no servidor."))
    result.findings.append(Finding(
        "crawl", "crawl-resumo", "info",
        f"Crawl: {len(result.pages)} páginas, "
        f"{len(result.endpoints)} endpoints, "
        f"{len(result.js_files)} arquivos JS",
        base,
        "Superfície descoberta por spider same-origin + JS + "
        "robots/sitemap. Endpoints com parâmetros alimentam injection/"
        "hunter automaticamente.",
        evidence="; ".join(result.endpoints[:12])))
    return result
