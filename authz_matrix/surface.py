"""Superfície web/nuvem/API além da matriz de autorização (somente leitura).

Verificações complementares, todas com requisições GET/OPTIONS ao alvo
autorizado — sem exploração, sem escrita, sem força bruta:

- headers de segurança e flags de cookie na resposta base;
- CORS permissivo (reflexão de Origin, credenciais);
- JWT fraco nas credenciais de teste (alg none, sem expiração, kid/jku);
- endpoints sensíveis expostos (.git, .env, actuator, swagger...) com
  detecção de catch-all/SPA para não gerar falso positivo;
- vazamento de informação (banner de versão, stack trace, listagem);
- métodos HTTP perigosos anunciados via OPTIONS (TRACE etc.);
- TLS: validade do certificado e versão negociada (handshake de leitura);
- metadados de nuvem: alerta se o alvo É o endpoint de metadados e
  assinatura de metadados em caminho exposto do próprio servidor.

Injeção, fuzzing, recon e CVEs vivem nos módulos próprios da suíte
(injection.py, fuzz.py, recon.py, cve.py); este módulo é postura/exposição.
"""

from __future__ import annotations

import base64
import json
import re
import ssl
import socket
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .core import Response, redact, similarity

SEVERITIES = ("alta", "media", "baixa", "info")
MAX_SURFACE_REQUESTS = 40

# fetch_raw(path, extra_headers, method) -> Response (com .headers)
FetchRaw = Callable[[str, Dict[str, str], str], Response]


@dataclass
class SurfaceFinding:
    check: str        # headers | cookies | cors | jwt | exposicao | vazamento | metodos | tls | cloud
    severity: str     # alta | media | baixa | info
    title: str
    detail: str
    evidence: str = ""


# --------------------------------------------------------------------------
# Headers / cookies / vazamento na resposta base
# --------------------------------------------------------------------------

_SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS", "media", True),
    ("content-security-policy", "Content-Security-Policy", "media", False),
    ("x-content-type-options", "X-Content-Type-Options", "baixa", False),
    ("referrer-policy", "Referrer-Policy", "baixa", False),
    ("permissions-policy", "Permissions-Policy", "baixa", False),
]


def check_headers(resp: Response, is_https: bool) -> List[SurfaceFinding]:
    findings = []
    headers = resp.headers or {}
    for name, label, severity, https_only in _SECURITY_HEADERS:
        if https_only and not is_https:
            continue
        if name not in headers:
            findings.append(SurfaceFinding(
                "headers", severity, f"Header {label} ausente",
                f"A resposta base não traz {label}; navegadores ficam sem "
                "essa camada de proteção."))
    csp = headers.get("content-security-policy", "")
    if "x-frame-options" not in headers and "frame-ancestors" not in csp:
        findings.append(SurfaceFinding(
            "headers", "media", "Sem proteção anti-clickjacking",
            "Nem X-Frame-Options nem CSP frame-ancestors: a página pode ser "
            "embutida em iframe de terceiros."))
    if not is_https:
        findings.append(SurfaceFinding(
            "headers", "alta", "API servida em HTTP puro",
            "base_url usa http:// — credenciais e dados trafegam sem TLS."))
    return findings


def check_cookies(resp: Response, is_https: bool) -> List[SurfaceFinding]:
    findings = []
    for cookie in (resp.headers or {}).get("set-cookie-list", []):
        name = cookie.split("=", 1)[0].strip()
        lowered = cookie.lower()
        missing = []
        if is_https and "secure" not in lowered:
            missing.append("Secure")
        if "httponly" not in lowered:
            missing.append("HttpOnly")
        if "samesite" not in lowered:
            missing.append("SameSite")
        if missing:
            findings.append(SurfaceFinding(
                "cookies", "media", f"Cookie {name} sem {'/'.join(missing)}",
                "Flags ausentes aumentam risco de roubo via XSS/rede e CSRF.",
                evidence=redact(cookie.split(";")[0].split("=")[0] + "=…; " +
                                "; ".join(cookie.split(";")[1:]))))
    return findings


_BANNER_HEADERS = ("server", "x-powered-by", "x-aspnet-version", "x-generator")
_STACK_PATTERNS = [
    re.compile(p, re.I) for p in (
        r"traceback \(most recent call last\)", r"at [\w.$]+\([\w.]+\.java:\d+\)",
        r"fatal error:.*on line \d+", r"stack trace", r"ora-\d{5}",
        r"sqlstate\[", r"microsoft ole db", r"pg_query\(\)",
    )]


def check_leakage(resp: Response) -> List[SurfaceFinding]:
    findings = []
    headers = resp.headers or {}
    for name in _BANNER_HEADERS:
        value = headers.get(name, "")
        if value and re.search(r"\d+\.\d+", value):
            findings.append(SurfaceFinding(
                "vazamento", "baixa", f"Banner de versão em {name}",
                "Versão exata do servidor/framework ajuda o atacante a mirar "
                "CVEs conhecidas.", evidence=redact(f"{name}: {value}")))
    body = resp.body or ""
    for pattern in _STACK_PATTERNS:
        if pattern.search(body):
            findings.append(SurfaceFinding(
                "vazamento", "media", "Stack trace/erro interno na resposta",
                "Detalhe interno vazando facilita mapear a aplicação.",
                evidence=redact(body)))
            break
    if re.search(r"(?i)<title>index of /", body):
        findings.append(SurfaceFinding(
            "vazamento", "media", "Listagem de diretório habilitada",
            "Index of/ expõe a estrutura de arquivos do servidor."))
    return findings


# --------------------------------------------------------------------------
# CORS
# --------------------------------------------------------------------------

EVIL_ORIGIN = "https://origem-nao-confiavel.example"


def check_cors(resp: Response) -> List[SurfaceFinding]:
    headers = resp.headers or {}
    acao = headers.get("access-control-allow-origin", "").strip()
    acac = headers.get("access-control-allow-credentials", "").strip().lower()
    if not acao:
        return []
    if acao == EVIL_ORIGIN:
        severity = "alta" if acac == "true" else "media"
        return [SurfaceFinding(
            "cors", severity, "CORS reflete qualquer Origin",
            "O servidor devolveu a Origin de teste em "
            "Access-Control-Allow-Origin"
            + (" com credenciais permitidas — site malicioso pode ler "
               "respostas autenticadas da vítima." if acac == "true"
               else " — qualquer site pode ler as respostas."))]
    if acao == "*" and acac == "true":
        return [SurfaceFinding(
            "cors", "media", "CORS '*' com credenciais",
            "Combinação inválida/perigosa: revise a política de CORS.")]
    if acao == "*":
        return [SurfaceFinding(
            "cors", "info", "CORS aberto (*)",
            "Aceitável para API pública sem credenciais; confirme se é o caso.")]
    return []


# --------------------------------------------------------------------------
# JWT fraco (análise local do token de teste; token nunca vai ao relatório)
# --------------------------------------------------------------------------

def _b64url_json(part: str) -> Optional[dict]:
    try:
        padded = part + "=" * (-len(part) % 4)
        return json.loads(base64.urlsafe_b64decode(padded))
    except Exception:
        return None


def analyze_jwt(token: str, identity_name: str) -> List[SurfaceFinding]:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return []
    header = _b64url_json(parts[0])
    payload = _b64url_json(parts[1])
    if header is None or payload is None:
        return []
    findings = []
    alg = str(header.get("alg", "")).lower()
    if alg in ("none", ""):
        findings.append(SurfaceFinding(
            "jwt", "alta", f"JWT de '{identity_name}' com alg=none",
            "Token sem assinatura: qualquer um pode forjar identidade."))
    if "jku" in header or "x5u" in header:
        findings.append(SurfaceFinding(
            "jwt", "media", f"JWT de '{identity_name}' com jku/x5u",
            "URL de chave no header é vetor clássico de confusão de chave; "
            "o servidor deve ignorar ou validar contra allowlist."))
    kid = str(header.get("kid", ""))
    if kid and (".." in kid or "/" in kid or "'" in kid):
        findings.append(SurfaceFinding(
            "jwt", "media", f"JWT de '{identity_name}' com kid suspeito",
            "kid com caminho/aspas sugere risco de path traversal ou injeção "
            "na busca da chave."))
    exp = payload.get("exp")
    if exp is None:
        findings.append(SurfaceFinding(
            "jwt", "media", f"JWT de '{identity_name}' sem expiração (exp)",
            "Token que nunca expira vaza uma vez e vale para sempre."))
    elif isinstance(exp, (int, float)):
        days = (exp - datetime.now(timezone.utc).timestamp()) / 86400
        if days > 30:
            findings.append(SurfaceFinding(
                "jwt", "baixa", f"JWT de '{identity_name}' com validade longa",
                f"Expira em ~{days:.0f} dias; prefira tokens curtos + refresh."))
    sensitive_claims = [k for k in payload
                        if k.lower() in ("password", "senha", "cpf", "secret")]
    if sensitive_claims:
        findings.append(SurfaceFinding(
            "jwt", "media", f"JWT de '{identity_name}' com dado sensível no payload",
            "Claims sensíveis no token (legível por qualquer um): "
            + ", ".join(sensitive_claims)))
    return findings


# --------------------------------------------------------------------------
# Endpoints sensíveis expostos (+ catch-all anti falso positivo)
# --------------------------------------------------------------------------

SENSITIVE_PATHS: List[Tuple[str, Optional[re.Pattern], str]] = [
    ("/.git/config", re.compile(r"\[core\]|repositoryformatversion"), "alta"),
    ("/.env", re.compile(r"(?m)^[A-Z_]{2,}="), "alta"),
    ("/actuator/env", re.compile(r"propertySources|systemEnvironment"), "alta"),
    ("/actuator", re.compile(r'"_links"|actuator'), "media"),
    ("/swagger-ui.html", re.compile(r"(?i)swagger"), "baixa"),
    ("/openapi.json", re.compile(r'"openapi"\s*:'), "baixa"),
    ("/api-docs", re.compile(r'"openapi"|"swagger"\s*:'), "baixa"),
    ("/server-status", re.compile(r"(?i)apache server status"), "media"),
    ("/debug", re.compile(r"(?i)debug|stack trace"), "media"),
    ("/latest/meta-data/", re.compile(r"ami-id|instance-id|iam/"), "alta"),
    ("/.aws/credentials", re.compile(r"aws_access_key_id"), "alta"),
    ("/backup.sql", re.compile(r"(?i)create table|insert into"), "alta"),
]
CATCH_ALL_PATH = "/authz-matrix-pagina-que-nao-existe-404"


def check_exposure(fetch_raw: FetchRaw) -> List[SurfaceFinding]:
    findings = []
    catch_all = fetch_raw(CATCH_ALL_PATH, {}, "GET")
    catch_all_body = catch_all.body if catch_all.status == 200 else ""
    for path, signature, severity in SENSITIVE_PATHS:
        resp = fetch_raw(path, {}, "GET")
        if resp.status != 200 or not resp.body:
            continue
        if signature and not signature.search(resp.body):
            continue
        # SPA/catch-all devolve o mesmo HTML para tudo: não é exposição.
        if catch_all_body and similarity(catch_all_body, resp.body) >= 0.9:
            continue
        findings.append(SurfaceFinding(
            "exposicao", severity, f"Endpoint sensível exposto: {path}",
            "Respondeu HTTP 200 com conteúdo característico sem autenticação.",
            evidence=redact(resp.body, 200)))
    return findings


def check_methods(resp: Response) -> List[SurfaceFinding]:
    allow = (resp.headers or {}).get("allow", "")
    methods = {m.strip().upper() for m in allow.split(",") if m.strip()}
    dangerous = methods & {"TRACE", "TRACK", "PUT", "DELETE", "PATCH"}
    if not dangerous:
        return []
    severity = "media" if {"TRACE", "TRACK"} & dangerous else "baixa"
    return [SurfaceFinding(
        "metodos", severity,
        f"Métodos anunciados via OPTIONS: {', '.join(sorted(dangerous))}",
        "TRACE/TRACK facilitam XST; escrita habilitada exige autorização "
        "forte em cada rota (a matriz testa a leitura).",
        evidence=redact(f"Allow: {allow}"))]


# --------------------------------------------------------------------------
# TLS e metadados de nuvem
# --------------------------------------------------------------------------

METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal",
                  "metadata.goog", "100.100.100.200"}


def check_cloud_target(base_url: str) -> List[SurfaceFinding]:
    host = (urlparse(base_url).hostname or "").lower()
    if host in METADATA_HOSTS:
        return [SurfaceFinding(
            "cloud", "alta", "Alvo é o endpoint de metadados da nuvem",
            "base_url aponta para o serviço de metadados da instância. Se "
            "isto é alcançável pela aplicação, há risco de SSRF roubando "
            "credenciais da nuvem — exija IMDSv2/token e bloqueie a rota.")]
    return []


def evaluate_tls(not_after: Optional[datetime], version: str,
                 now: Optional[datetime] = None) -> List[SurfaceFinding]:
    findings = []
    now = now or datetime.now(timezone.utc)
    if not_after is not None:
        days = (not_after - now).days
        if days < 0:
            findings.append(SurfaceFinding(
                "tls", "alta", "Certificado TLS expirado",
                f"Expirou há {-days} dia(s)."))
        elif days < 30:
            findings.append(SurfaceFinding(
                "tls", "media", "Certificado TLS perto de expirar",
                f"Restam {days} dia(s) de validade."))
    if version and version not in ("TLSv1.2", "TLSv1.3"):
        findings.append(SurfaceFinding(
            "tls", "media", f"TLS antigo negociado: {version}",
            "Prefira TLS 1.2+; versões anteriores têm ataques conhecidos."))
    return findings


def check_tls(base_url: str, timeout: float = 8.0) -> List[SurfaceFinding]:
    parsed = urlparse(base_url)
    if parsed.scheme != "https" or not parsed.hostname:
        return []
    context = ssl.create_default_context()
    try:
        with socket.create_connection(
                (parsed.hostname, parsed.port or 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=parsed.hostname) as tls:
                cert = tls.getpeercert() or {}
                version = tls.version() or ""
    except Exception as exc:
        return [SurfaceFinding(
            "tls", "media", "Falha no handshake TLS",
            f"Não foi possível validar o certificado: {exc}")]
    not_after = None
    raw = cert.get("notAfter")
    if raw:
        try:
            not_after = datetime.strptime(
                raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return evaluate_tls(not_after, version)


# --------------------------------------------------------------------------
# Orquestração
# --------------------------------------------------------------------------

def run_surface(base_url: str, fetch_raw: FetchRaw,
                jwt_tokens: Optional[Dict[str, str]] = None,
                timeout: float = 8.0,
                include_tls: bool = True) -> List[SurfaceFinding]:
    """Roda todas as verificações de superfície (≤ ~16 requisições)."""
    is_https = base_url.startswith("https://")
    findings: List[SurfaceFinding] = []
    findings += check_cloud_target(base_url)

    base = fetch_raw("/", {}, "GET")
    if base.error:
        findings.append(SurfaceFinding(
            "headers", "info", "Base inacessível para checagem de superfície",
            f"GET / falhou: {base.error}"))
    else:
        findings += check_headers(base, is_https)
        findings += check_cookies(base, is_https)
        findings += check_leakage(base)

    cors_resp = fetch_raw("/", {"Origin": EVIL_ORIGIN}, "GET")
    if not cors_resp.error:
        findings += check_cors(cors_resp)

    options = fetch_raw("/", {}, "OPTIONS")
    if not options.error:
        findings += check_methods(options)

    findings += check_exposure(fetch_raw)

    for identity_name, token in (jwt_tokens or {}).items():
        findings += analyze_jwt(token, identity_name)

    if include_tls:
        findings += check_tls(base_url, timeout=timeout)

    order = {name: i for i, name in enumerate(SEVERITIES)}
    return sorted(findings, key=lambda f: order.get(f.severity, 9))
