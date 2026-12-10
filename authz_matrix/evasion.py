"""Evasão controlada de WAF + virtual host discovery.

Pergunta profissional: a borda bloqueia de verdade ou só o payload
óbvio? Sondas de prova (marcador inofensivo, sem exploração) em
variações consagradas — double encoding, unicode, comentários SQL,
whitespace alternativo, HPP, JSON, case — relatando quais passaram.
Se a variação passa e o payload direto é bloqueado, a regra é
contornável e o cliente precisa saber.

Virtual host: Host header alternativo revelando app interna/default
vhost no mesmo IP (clássico atrás de CDN e em hospedagem compartilhada).
"""

from __future__ import annotations

import secrets
import urllib.parse
from typing import Callable, List, Tuple

from .core import Response
from .findings import Finding

_BLOCK_STATUSES = {403, 406, 429, 503}
_BLOCK_WORDS = ("blocked", "forbidden", "attention required",
                "access denied", "request blocked", "waf", "cloudflare",
                "incapsula", "mod_security", "not acceptable")


def _blocked(resp: Response, clean_status) -> bool:
    if resp.status in _BLOCK_STATUSES and clean_status not in _BLOCK_STATUSES:
        return True
    body = (resp.body or "")[:3000].lower()
    return resp.status in _BLOCK_STATUSES and \
        any(word in body for word in _BLOCK_WORDS)


def _variants(marker: str) -> List[Tuple[str, str, dict]]:
    """(nome, query_string, headers) — sondas de prova com marcador."""
    xss = f"<script>alert('{marker}')</script>"
    sqli = f"1' UNION SELECT '{marker}'--"
    return [
        ("payload-direto-xss", "amx_q=" + urllib.parse.quote(xss), {}),
        ("payload-direto-sqli", "amx_id=" + urllib.parse.quote(sqli), {}),
        ("double-url-encoding",
         "amx_q=" + urllib.parse.quote(urllib.parse.quote(xss)), {}),
        ("unicode-overlong",
         "amx_q=%c0%bcscript%c0%bealert('" + marker + "')", {}),
        ("case-variation",
         "amx_q=" + urllib.parse.quote(
             f"<ScRiPt>alert('{marker}')</sCrIpT>"), {}),
        ("svg-event-handler",
         "amx_q=" + urllib.parse.quote(
             f"<svg/onload=alert('{marker}')>"), {}),
        ("sql-comment-injection",
         "amx_id=" + urllib.parse.quote(
             f"1' UNI/**/ON SEL/**/ECT '{marker}'--"), {}),
        ("sql-whitespace-tab",
         "amx_id=" + urllib.parse.quote(
             f"1'\tUNION\tSELECT\t'{marker}'--"), {}),
        ("sql-mixed-case",
         "amx_id=" + urllib.parse.quote(
             f"1' uNiOn sElEcT '{marker}'--"), {}),
        ("parameter-pollution",
         "amx_id=1&amx_id=" + urllib.parse.quote(
             f"' UNION SELECT '{marker}'--"), {}),
        ("null-byte",
         "amx_q=" + urllib.parse.quote(xss) + "%00", {}),
        ("html-entity",
         "amx_q=" + urllib.parse.quote(
             f"&lt;script&gt;alert('{marker}')"), {}),
    ]


def check_waf_evasion(base_url: str,
                      fetch: Callable[..., Response]) -> List[Finding]:
    """Testa se variações de prova furam a filtragem da borda."""
    base = base_url.rstrip("/")
    marker = "amx" + secrets.token_hex(4)
    clean = fetch(base + "/?amx_q=teste", "GET", None, {})
    if clean.status is None:
        return []
    results = []
    for name, query, headers in _variants(marker):
        resp = fetch(f"{base}/?{query}", "GET", None, headers)
        if resp.status is None:
            continue
        reflected = marker in (resp.body or "")
        results.append((name, resp.status, _blocked(resp, clean.status),
                        reflected))
    if not results:
        return []
    direct = [r for r in results if r[0].startswith("payload-direto")]
    variants = [r for r in results if not r[0].startswith("payload-direto")]
    direct_blocked = any(r[2] for r in direct)
    passed = [r for r in variants if not r[2]]
    reflected_passed = [r for r in passed if r[3]]

    if direct_blocked and passed:
        names = ", ".join(r[0] for r in passed)
        severity = "alta" if reflected_passed else "media"
        return [Finding(
            "evasion", "waf-evasao", severity,
            "WAF contornável: variação de payload passou pela borda",
            base,
            "O payload direto foi bloqueado, mas estas variações de "
            f"prova NÃO foram: {names}. " +
            ("O marcador ainda foi refletido na resposta — a aplicação "
             "recebeu e devolveu o conteúdo, ou seja, a regra protege "
             "só contra o formato óbvio. " if reflected_passed else
             "A borda deixou passar o formato alternativo; se a "
             "aplicação normalizar (decode duplo, charset), o payload "
             "chega íntegro. ") +
            "Sondas inofensivas com marcador, sem exploração.",
            evidence="; ".join(f"{n}={s}" for n, s, _b, _r in results),
            remediation="Regras devem normalizar antes de inspecionar "
                        "(decode recursivo, charset, comentários SQL) e "
                        "a aplicação não pode depender só do WAF: "
                        "parametrização/escape continuam obrigatórios.",
            confidence="confirmado" if reflected_passed else "provavel")]
    if direct_blocked and not passed:
        return [Finding(
            "evasion", "waf-evasao", "info",
            "Borda bloqueou payload direto e variações testadas",
            base,
            f"{len(results)} sondas de prova (encoding, case, "
            "comentário SQL, HPP, unicode) foram bloqueadas. Bom sinal "
            "— não garante ausência de bypass, mas cobre o repertório "
            "clássico.",
            evidence="; ".join(f"{n}={s}" for n, s, _b, _r in results),
            remediation="Mantenha regras atualizadas e teste a origem "
                        "diretamente (módulo origin).")]
    if not direct_blocked:
        reflected = [r[0] for r in direct if r[3]]
        return [Finding(
            "evasion", "waf-ausente", "media" if reflected else "info",
            "Sem filtragem de borda detectada para payload de prova",
            base,
            "Payload direto de XSS/SQLi (marcador inofensivo) não foi "
            "bloqueado" +
            (" e o marcador foi refletido na resposta." if reflected
             else ".") +
            " Ou não há WAF, ou ele está em modo de monitoramento "
            "(COUNT/log) em vez de bloqueio.",
            evidence="; ".join(f"{n}={s}" for n, s, _b, _r in results),
            remediation="Ative bloqueio nas regras gerenciadas ou "
                        "confirme que a aplicação trata a entrada "
                        "(módulos injection/advanced).",
            confidence="provavel")]
    return []


_VHOST_LABELS = ["admin", "internal", "intranet", "dev", "staging",
                 "test", "api", "portal", "app", "backend", "default",
                 "localhost", "cpanel", "webmail", "git", "jenkins"]


def check_vhosts(base_url: str, fetch: Callable[..., Response],
                 domain: str = "") -> List[Finding]:
    """Host header alternativo servindo conteúdo diferente = vhost oculto."""
    base = base_url.rstrip("/")
    parsed = urllib.parse.urlparse(base)
    host = domain or parsed.hostname or ""
    if not host or "." not in host or host.replace(".", "").isdigit():
        return []  # IP direto: sem domínio p/ derivar vhosts
    registrable = ".".join(host.split(".")[-2:])
    baseline = fetch(base + "/", "GET", None, {"Host": host})
    unknown = fetch(base + "/", "GET", None,
                    {"Host": f"amx-inexistente-{secrets.token_hex(4)}."
                             f"{registrable}"})
    if baseline.status is None or unknown.status is None:
        return []

    def signature(resp: Response):
        return (resp.status, len(resp.body or ""))

    default_sig = signature(unknown)
    findings = []
    for label in _VHOST_LABELS:
        vhost = f"{label}.{registrable}"
        if vhost == host:
            continue
        resp = fetch(base + "/", "GET", None, {"Host": vhost})
        if resp.status is None or resp.status in (400, 421):
            continue
        if signature(resp) != default_sig and resp.status < 400:
            findings.append(Finding(
                "evasion", "vhost-oculto", "media",
                f"Virtual host responde no mesmo servidor: {vhost}",
                vhost,
                "Host header alternativo serviu conteúdo diferente do "
                "vhost padrão/inexistente: há outra aplicação no mesmo "
                "IP, possivelmente sem a proteção/CDN do host "
                "principal e fora do inventário.",
                evidence=f"status={resp.status} "
                         f"bytes={len(resp.body or '')} "
                         f"(padrão: {default_sig[0]}/{default_sig[1]})",
                remediation="Inventarie vhosts, aplique a mesma "
                            "proteção de borda e desative o default "
                            "vhost que serve conteúdo.",
                confidence="provavel"))
    return findings
