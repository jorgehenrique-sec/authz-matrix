"""XSS armazenado e DOM — o que o módulo de injeção (refletido) não cobre.

Método (OWASP WSTG-CLNT-01, ideias consagradas reimplementadas do zero):

- **Armazenado**: só em alvo *declarado* na config (``xss.stored``),
  porque gravar conteúdo é efeito colateral. Envia um marcador inerte
  (tag customizada ``<amx-TOKEN>``, nunca script executável), relê a
  página de leitura e só confirma se o marcador voltar **sem
  codificação** em contexto HTML/atributo. Cleanup opcional declarado.
- **DOM**: análise estática fonte→sink do HTML/JS servido (página +
  scripts same-origin, com tetos). Fonte = dado controlado pelo
  atacante (``location.hash``, ``postMessage``...), sink = API que
  executa/interpreta HTML (``innerHTML``, ``eval``...). Fluxo direto
  na mesma expressão = alta; fonte e sink no mesmo arquivo = média
  (provável, pede confirmação manual — sem browser headless não há
  como provar execução, e o relatório diz isso).
- **postMessage sem checagem de origem**: listener de ``message`` que
  usa ``event.data`` sem comparar ``event.origin``.

Nada aqui executa payload de verdade no navegador de ninguém: o
marcador é inerte e a análise DOM é leitura de código público.
"""

from __future__ import annotations

import re
import secrets
import urllib.parse
from typing import Callable, Dict, List, Optional

from .core import Response, redact
from .findings import Finding

Fetch = Callable[..., Response]

MAX_STORED_TARGETS = 5
MAX_DOM_PAGES = 10
MAX_SCRIPTS_PER_PAGE = 5

# Fontes DOM (dado controlado pelo atacante) — WSTG-CLNT-01.
DOM_SOURCES = {
    "location.hash": re.compile(r"location\.hash"),
    "location.search": re.compile(r"location\.search"),
    "location.href": re.compile(r"location\.href"),
    "document.URL": re.compile(r"document\.URL"),
    "document.referrer": re.compile(r"document\.referrer"),
    "window.name": re.compile(r"window\.name"),
    "postMessage (event.data)": re.compile(r"\.data\b"),
    "localStorage": re.compile(r"localStorage\.getItem"),
    "sessionStorage": re.compile(r"sessionStorage\.getItem"),
    "URLSearchParams": re.compile(r"URLSearchParams"),
}
# Sinks DOM (interpretam/executam o dado).
DOM_SINKS = {
    "innerHTML": re.compile(r"\.innerHTML\s*\+?="),
    "outerHTML": re.compile(r"\.outerHTML\s*\+?="),
    "insertAdjacentHTML": re.compile(r"insertAdjacentHTML\s*\("),
    "document.write": re.compile(r"document\.write(?:ln)?\s*\("),
    "eval": re.compile(r"\beval\s*\("),
    "new Function": re.compile(r"new\s+Function\s*\("),
    "setTimeout(string)": re.compile(r"set(?:Timeout|Interval)\s*\(\s*[\"'`]"),
    "jQuery .html()": re.compile(r"\.html\s*\("),
    "dangerouslySetInnerHTML": re.compile(r"dangerouslySetInnerHTML"),
    "location = (redirect)": re.compile(
        r"(?:window\.)?location(?:\.href)?\s*=(?!=)"),
}
_MESSAGE_LISTENER = re.compile(
    r"addEventListener\s*\(\s*[\"']message[\"']|onmessage\s*=")
_ORIGIN_CHECK = re.compile(r"\.origin\s*(?:===?|!==?)|origin\s*(?:===?|!==?)")
_SCRIPT_SRC = re.compile(
    r"<script[^>]+src\s*=\s*[\"']([^\"']+)[\"']", re.I)
_SCRIPT_INLINE = re.compile(r"<script(?![^>]+src)[^>]*>(.*?)</script>",
                             re.I | re.S)


def analyze_dom(code: str, where: str) -> List[Finding]:
    """Fonte→sink num trecho de JS. Função pura (testável sem rede)."""
    findings: List[Finding] = []
    sources = [name for name, rx in DOM_SOURCES.items() if rx.search(code)]
    sinks = [name for name, rx in DOM_SINKS.items() if rx.search(code)]
    if sources and sinks:
        # Fluxo direto: sink e fonte na mesma linha/expressão, ou
        # variável alimentada pela fonte usada no sink logo depois.
        direct = False
        for line in code.splitlines():
            if any(rx.search(line) for rx in DOM_SINKS.values()) and \
                    any(rx.search(line) for rx in DOM_SOURCES.values()):
                direct = True
                break
        if not direct:
            assigned = re.findall(
                r"(?:var|let|const)?\s*([A-Za-z_$][\w$]*)\s*=\s*[^;\n]*"
                r"(?:location\.|document\.(?:URL|referrer)|window\.name|"
                r"\.data\b|localStorage|sessionStorage|URLSearchParams)",
                code)
            for var in assigned:
                if re.search(r"(?:innerHTML|outerHTML)\s*\+?=\s*[^;\n]*\b"
                             + re.escape(var) + r"\b", code) or \
                        re.search(r"(?:document\.write|eval|insertAdjacentHTML)"
                                  r"\s*\([^)]*\b" + re.escape(var) + r"\b",
                                  code):
                    direct = True
                    break
        findings.append(Finding(
            "xss", "xss-dom", "alta" if direct else "media",
            f"XSS DOM {'(fluxo direto fonte→sink)' if direct else 'provável'}"
            f" em {where}",
            where,
            f"Fonte(s) {', '.join(sources)} alcança(m) sink(s) "
            f"{', '.join(sinks)}"
            + (" na mesma expressão/variável: dado do atacante é "
               "interpretado como HTML/código no navegador da vítima."
               if direct else
               " no mesmo arquivo: provável fluxo fonte→sink, confirme "
               "manualmente no navegador (sem headless não provamos "
               "execução)."),
            evidence=redact(f"fontes={sources} sinks={sinks}"),
            remediation="Use sinks seguros (textContent), autoescape do "
                        "framework e DOMPurify quando HTML for necessário; "
                        "CSP como defesa em profundidade.",
            confidence="provavel"))
    if _MESSAGE_LISTENER.search(code) and not _ORIGIN_CHECK.search(code) \
            and sinks:
        findings.append(Finding(
            "xss", "postmessage-sem-origem", "media",
            f"postMessage sem checagem de origem em {where}",
            where,
            "Listener de 'message' usa o dado recebido sem comparar "
            "event.origin com uma allowlist: qualquer site pode enviar "
            "mensagem e alcançar o sink DOM.",
            remediation="Valide event.origin contra allowlist exata antes "
                        "de usar event.data; nunca '*' em dado sensível.",
            confidence="provavel"))
    return findings


class XssScanner:
    """Armazenado (alvo declarado) + DOM (leitura de página/scripts)."""

    def __init__(self, base_url: str, fetch: Fetch,
                 config: Optional[dict] = None):
        self.base_url = base_url.rstrip("/")
        self.fetch = fetch
        self.config = config or {}
        self.token = secrets.token_hex(4)
        self.skipped: List[str] = []

    # -- armazenado --------------------------------------------------------
    def check_stored(self, target: dict) -> List[Finding]:
        path = str(target.get("path") or "")
        field = str(target.get("field") or "texto")
        read_path = str(target.get("read_path") or path)
        method = str(target.get("method") or "POST").upper()
        if not path.startswith("/") or method not in ("POST", "PUT"):
            self.skipped.append(
                f"xss.stored {path!r}: exige path /... e POST/PUT declarado")
            return []
        marker = f"amx{self.token}"
        payloads = [f"<{marker}>", f'"><{marker}>']
        extra = {str(k): str(v)
                 for k, v in (target.get("extra") or {}).items()}
        for payload in payloads:
            resp = self.fetch(self.base_url + path, method,
                              data={**extra, field: payload})
            if resp.status is None or resp.status >= 500:
                self.skipped.append(
                    f"xss.stored {path}: escrita respondeu "
                    f"{resp.status or resp.error}")
                return []
            read = self.fetch(self.base_url + read_path, "GET")
            body = read.body or ""
            if f"<{marker}>" in body:
                findings = [Finding(
                    "xss", "xss-armazenado", "alta",
                    f"XSS armazenado em {path} ({field}) → lido em "
                    f"{read_path}",
                    f"{path} ({field})",
                    "Marcador inerte gravado voltou SEM codificação na "
                    "página de leitura: conteúdo de um usuário é "
                    "interpretado como HTML no navegador de quem lê "
                    "(WSTG-INPV-02). Payload de prova, sem script.",
                    evidence=redact(f"marcador <{marker}> presente em "
                                    f"{read_path} (HTTP {read.status})"),
                    remediation="Codifique na saída conforme o contexto, "
                                "sanitize HTML permitido com allowlist "
                                "(DOMPurify) e aplique CSP.",
                    confidence="confirmado")]
                self._cleanup(target)
                return findings
            if f"&lt;{marker}&gt;" in body:
                break  # codificado: seguro neste contexto
        self._cleanup(target)
        return []

    def _cleanup(self, target: dict) -> None:
        cleanup = target.get("cleanup") or {}
        path = str(cleanup.get("path") or "")
        method = str(cleanup.get("method") or "DELETE").upper()
        if path.startswith("/") and method in ("DELETE", "POST"):
            self.fetch(self.base_url + path, method,
                       data={str(k): str(v) for k, v in
                             (cleanup.get("data") or {}).items()} or None)

    # -- DOM ----------------------------------------------------------------
    def check_dom_page(self, path: str) -> List[Finding]:
        resp = self.fetch(self.base_url + path, "GET")
        if resp.status is None or not resp.body:
            return []
        findings: List[Finding] = []
        for code in _SCRIPT_INLINE.findall(resp.body):
            findings.extend(analyze_dom(code, path))
        base_host = urllib.parse.urlparse(self.base_url).netloc
        for src in _SCRIPT_SRC.findall(resp.body)[:MAX_SCRIPTS_PER_PAGE]:
            url = urllib.parse.urljoin(self.base_url + path, src)
            parsed = urllib.parse.urlparse(url)
            if parsed.netloc != base_host:
                continue  # só same-origin: escopo é um host
            script = self.fetch(url, "GET")
            if script.body:
                findings.extend(analyze_dom(script.body, parsed.path))
        # Dedupe por check+alvo (mesma página pode repetir o padrão).
        seen, out = set(), []
        for finding in findings:
            if finding.key not in seen:
                seen.add(finding.key)
                out.append(finding)
        return out

    def run(self, dom_paths: Optional[List[str]] = None) -> List[Finding]:
        findings: List[Finding] = []
        for target in (self.config.get("stored") or [])[:MAX_STORED_TARGETS]:
            findings.extend(self.check_stored(target))
        paths = dom_paths or self.config.get("dom_paths") or ["/"]
        for path in list(paths)[:MAX_DOM_PAGES]:
            if isinstance(path, str) and path.startswith("/"):
                findings.extend(self.check_dom_page(path))
        return findings
