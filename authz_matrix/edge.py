"""Borda (CDN/WAF/cache): fingerprint, backoff adaptativo e cache.

O que as ferramentas maduras fazem e scanner ingênuo não:
- **wafw00f/Dalfox**: identificam o WAF antes de atacar — sem isso o
  scan vira falso negativo (tudo 403) ou bloqueio do IP do pentester.
- **Backoff adaptativo**: 429/503/Retry-After reduz o ritmo sozinho,
  sempre respeitando o teto do escopo (nunca acelera além dele).
- **Cache poisoning (PortSwigger)**: header não-chaveado refletido +
  resposta cacheável. A prova aqui é segura: cache-buster único do
  operador, marcador próprio e confirmação em requisição limpa — se o
  marcador persistir, envenenou; o buster garante que nenhum usuário
  real recebe a resposta envenenada.
"""

from __future__ import annotations

import re
import secrets
import time
import urllib.parse
from typing import Callable, Dict, List, Optional, Tuple

from .core import Response, redact
from .findings import Finding

# Assinaturas (headers/cookies/corpo) -> fornecedor. Só identificação;
# nenhuma técnica de bypass é aplicada automaticamente.
_WAF_SIGNATURES = [
    ("Cloudflare", ("cf-ray", "cf-cache-status"), ("cloudflare",)),
    ("Akamai", ("x-akamai-transformed",), ("akamai", "reference #")),
    ("AWS WAF/ALB", ("x-amzn-requestid", "x-amz-apigw-id"), ("awselb",)),
    ("Imperva/Incapsula", ("x-iinfo",), ("incap_ses", "visid_incap")),
    ("Sucuri", ("x-sucuri-id", "x-sucuri-cache"), ("sucuri",)),
    ("Fastly", ("x-served-by", "x-fastly-request-id"), ("fastly",)),
    ("Azure Front Door/WAF", ("x-azure-ref",), ("azure",)),
    ("F5 BIG-IP", (), ("bigipserver", "f5 networks")),
    ("ModSecurity", (), ("mod_security", "modsecurity")),
    ("Wordfence", (), ("wordfence",)),
]
_BLOCK_STATUSES = {403, 406, 429, 503}


def fingerprint_waf(resp: Response) -> Tuple[str, float]:
    """(fornecedor, confiança 0-1) a partir de uma resposta qualquer."""
    headers = {str(k).lower(): str(v).lower()
               for k, v in (resp.headers or {}).items()}
    blob = " ".join(headers.values()) + " " + (resp.body or "")[:4000].lower()
    cookie = headers.get("set-cookie", "")
    best, score = "", 0.0
    for vendor, header_names, needles in _WAF_SIGNATURES:
        hits = sum(1 for h in header_names if h in headers)
        hits += sum(1 for n in needles if n in blob or n in cookie)
        confidence = min(1.0, hits * 0.5)
        if confidence > score:
            best, score = vendor, confidence
    return best, score


def detect_waf(base_url: str, fetch: Callable[..., Response]) -> List[Finding]:
    """Preflight limpo + uma sonda de provocação (padrão Dalfox)."""
    base = base_url.rstrip("/")
    clean = fetch(base + "/", "GET", None, {})
    vendor, confidence = fingerprint_waf(clean)
    probe_path = "/?amx_waf_probe=" + urllib.parse.quote(
        "<script>alert(1)</script>")
    probe = fetch(base + probe_path, "GET", None, {})
    probe_vendor, probe_conf = fingerprint_waf(probe)
    if probe_conf > confidence:
        vendor, confidence = probe_vendor, probe_conf
    blocked = probe.status in _BLOCK_STATUSES and \
        clean.status not in _BLOCK_STATUSES
    # 429 com Retry-After no preflight é rate-limit comum, não WAF.
    if not vendor and not blocked:
        return []
    if vendor:
        title = f"WAF/CDN detectado: {vendor}"
        detail = (f"Assinatura de {vendor} (confiança "
                  f"{confidence:.0%}). Resultados de injeção/fuzz podem "
                  "ser filtrados — falso negativo é o risco, e o "
                  "backoff adaptativo já reduz o ritmo em 429/503.")
    else:
        title = "Bloqueio de borda detectado (WAF desconhecido)"
        detail = (f"A sonda de provocação voltou HTTP {probe.status} "
                  f"enquanto a requisição limpa voltou {clean.status}: "
                  "há filtragem ativa na borda.")
    return [Finding(
        "edge", "waf-detectado", "info", title, base, detail,
        evidence=f"limpo={clean.status} sonda={probe.status}",
        remediation="Combine janela/allowlist do IP de teste com o "
                    "cliente ou teste também a origem; não interprete "
                    "403 em massa como 'sem vulnerabilidade'.",
        confidence="provavel" if confidence < 1 else "confirmado")]


class BackoffPolicy:
    """Ritmo adaptativo: só desacelera; teto do escopo continua valendo.

    429/503 ou Retry-After -> cooldown exponencial (teto 30s) e delay
    base multiplicado; sucesso sustentado relaxa de volta ao base.
    Relógio injetável para teste determinístico.
    """

    def __init__(self, base_delay: float, clock=time.monotonic):
        self.base_delay = max(base_delay, 0.05)
        self.clock = clock
        self.factor = 1.0
        self.cooldown_until = 0.0
        self.events = 0

    @property
    def delay(self) -> float:
        return self.base_delay * self.factor

    def wait_seconds(self) -> float:
        return max(0.0, self.cooldown_until - self.clock())

    def register(self, resp: Optional[Response]) -> None:
        if resp is None or resp.status is None:
            return
        headers = {str(k).lower(): str(v)
                   for k, v in (resp.headers or {}).items()}
        retry_after = headers.get("retry-after", "")
        if resp.status in (429, 503) or retry_after:
            self.events += 1
            self.factor = min(self.factor * 2, 16.0)
            wait = self.delay
            if retry_after.isdigit():
                wait = max(wait, min(int(retry_after), 30))
            self.cooldown_until = self.clock() + wait
        elif resp.status < 400 and self.factor > 1:
            self.factor = max(1.0, self.factor / 1.5)


def _cacheable(resp: Response) -> str:
    headers = {str(k).lower(): str(v)
               for k, v in (resp.headers or {}).items()}
    control = headers.get("cache-control", "").lower()
    if "no-store" in control or "private" in control:
        return ""
    if "public" in control or "s-maxage" in control or \
            re.search(r"max-age=[1-9]", control):
        return f"Cache-Control: {control}"
    if headers.get("age", "").isdigit() and int(headers["age"]) > 0:
        return f"Age: {headers['age']}"
    for name in ("x-cache", "cf-cache-status", "x-cache-status"):
        if "hit" in headers.get(name, "").lower():
            return f"{name}: {headers[name]}"
    return ""


def check_cache_poisoning(base_url: str,
                          fetch: Callable[..., Response],
                          path: str = "/") -> List[Finding]:
    """Header não-chaveado refletido + cache = envenenamento.

    Prova segura: URL com cache-buster único; marcador só existe nessa
    URL, nenhum usuário real a visita. Confirmação em requisição limpa.
    """
    base = base_url.rstrip("/")
    marker = "amx" + secrets.token_hex(6) + ".example.invalid"
    buster = "amx_cb=" + secrets.token_hex(6)
    sep = "&" if "?" in path else "?"
    url = f"{base}{path}{sep}{buster}"
    poisoned = fetch(url, "GET", None, {"X-Forwarded-Host": marker})
    if marker not in (poisoned.body or "") and \
            marker not in str(poisoned.headers or {}):
        return []
    cache_evidence = _cacheable(poisoned)
    clean = fetch(url, "GET", None, {})
    persisted = marker in (clean.body or "")
    if persisted:
        return [Finding(
            "edge", "cache-poisoning", "alta",
            "Web cache poisoning confirmado (header não-chaveado)",
            path,
            "X-Forwarded-Host foi refletido e a resposta envenenada "
            "foi servida depois para requisição limpa na mesma URL "
            "(cache-buster do operador; nenhum usuário real exposto). "
            "Em URL real, isso vira XSS/redirect para todos os "
            "visitantes até o cache expirar.",
            evidence=f"marcador persistiu sem o header; {cache_evidence}",
            remediation="Não reflita headers não-chaveados, inclua-os "
                        "na chave de cache ou marque a resposta "
                        "Cache-Control: private, no-store.")]
    if cache_evidence:
        return [Finding(
            "edge", "cache-poisoning", "media",
            "Header não-chaveado refletido em resposta cacheável",
            path,
            "X-Forwarded-Host é refletido e a resposta é cacheável, "
            "mas o marcador não persistiu na confirmação (cache pode "
            "não ter armazenado esta variante). Risco provável.",
            evidence=cache_evidence,
            remediation="Não reflita X-Forwarded-Host sem validação "
                        "contra allowlist de hosts.",
            confidence="provavel")]
    # Sem cache compartilhado, reflexão de host já é coberta pelo
    # módulo advanced (host-header) — não duplicar achado.
    return []
