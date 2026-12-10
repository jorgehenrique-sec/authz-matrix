"""Módulo avançado: JWT, GraphQL, XXE, prototype pollution, desserialização,
OAuth/OIDC, host-header injection e NoSQL injection.

Mesma filosofia do resto da suíte: técnicas consagradas (famílias de checks
do Burp Scanner/ZAP/Nuclei) reimplementadas do zero, payloads de *prova*,
sem destruição, sem brute force online, sem escrita destrutiva:

- JWT: quebra OFFLINE de segredo HMAC fraco contra wordlist curta embutida
  (nenhuma requisição; o segredo encontrado nunca é impresso) + claims
  fracas (sem aud/iss). Complementa o analyze_jwt da superfície.
- GraphQL: introspection habilitada, batching e sugestões de campo —
  só consultas de leitura (__typename/__schema).
- XXE: entidade INTERNA de prova (expansão de DTD). Nunca entidade externa
  para destino arbitrário (isso seria SSRF sem allowlist).
- Prototype pollution: marcador em ``__proto__`` e releitura do recurso;
  achado só se o marcador PERSISTIR fora do eco da própria requisição.
- Desserialização: detecção passiva de blobs serializados (Java/PHP/
  pickle/.NET) em cookies/headers/corpo — nenhum payload é enviado.
- OAuth/OIDC: discovery público (PKCE, implicit, password grant) e sonda
  de redirect_uri aberto observando só o Location (não segue redirect).
- Host-header: X-Forwarded-Host refletido (cache poisoning / reset).
- NoSQL: operadores ($ne/$gt) comparados à linha de base, com replay.

Tudo atrás do ``--authorized``, do escopo declarado e do orçamento global
de requisições da CLI.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import urllib.parse
from typing import Callable, Dict, List, Optional

from .core import Response, redact, similarity
from .findings import Finding

# fetch(url, method, data, headers, raw_body=, content_type=) -> Response
Fetch = Callable[..., Response]

MAX_PATHS = 12
EVIL_HOST = "amx-evil.example"

# Wordlist curta de segredos HMAC comuns (quebra offline, sem rede).
# Não é brute force online: testa só o token que o operador já possui.
WEAK_SECRETS = [
    "secret", "secret123", "supersecret", "super-secret", "mysecret",
    "jwtsecret", "jwt-secret", "your-256-bit-secret", "your_secret_key",
    "secretkey", "secret-key", "key", "private", "password", "password123",
    "123456", "12345678", "123456789", "1234567890", "qwerty", "letmein",
    "admin", "admin123", "test", "testing", "dev", "development",
    "production", "changeme", "default", "example", "demo", "sample",
    "auth", "token", "access_token", "refresh_token", "session",
    "keyboard cat", "shhhhhhared-secret", "s3cr3t", "secreto", "senha",
    "senha123", "minhasenha", "chave", "chavesecreta", "segredo",
    "authz-matrix", "node", "express", "django-insecure", "flask",
    "laravel", "rails", "spring", "jwt", "hs256", "signing-key",
    "signing_key", "hmac", "shared-secret", "topsecret", "top-secret",
    "verysecret", "ultrasecret", "p@ssw0rd", "passw0rd", "abc123",
    "111111", "000000", "secret1", "secret12", "secret1234",
]

_HMAC_ALGS = {"hs256": hashlib.sha256, "hs384": hashlib.sha384,
              "hs512": hashlib.sha512}


def _b64url_decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def _b64url_json(part: str) -> Optional[dict]:
    try:
        value = json.loads(_b64url_decode(part))
        return value if isinstance(value, dict) else None
    except Exception:
        return None


def crack_jwt_secret(token: str,
                     wordlist: Optional[List[str]] = None) -> bool:
    """True se o segredo HMAC do token está na wordlist (offline)."""
    parts = (token or "").strip().split(".")
    if len(parts) != 3:
        return False
    header = _b64url_json(parts[0])
    if not header:
        return False
    digestmod = _HMAC_ALGS.get(str(header.get("alg", "")).lower())
    if digestmod is None:
        return False
    try:
        signature = _b64url_decode(parts[2])
    except Exception:
        return False
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    for candidate in (wordlist if wordlist is not None else WEAK_SECRETS):
        expected = hmac.new(candidate.encode(), signing_input,
                            digestmod).digest()
        if hmac.compare_digest(expected, signature):
            return True
    return False


def analyze_jwt_advanced(token: str, identity_name: str) -> List[Finding]:
    parts = (token or "").strip().split(".")
    if len(parts) != 3:
        return []
    header, payload = _b64url_json(parts[0]), _b64url_json(parts[1])
    if header is None or payload is None:
        return []
    findings: List[Finding] = []
    target = f"JWT de '{identity_name}'"
    if crack_jwt_secret(token):
        findings.append(Finding(
            "advanced", "jwt-segredo-fraco", "critica",
            f"JWT de '{identity_name}' assinado com segredo fraco conhecido",
            target,
            "O segredo HMAC foi recuperado offline contra uma wordlist "
            "curta de segredos comuns: qualquer pessoa pode forjar tokens "
            "válidos (inclusive admin) sem tocar no servidor.",
            evidence="assinatura HMAC confere com segredo da wordlist "
                     "(segredo não impresso)",
            remediation="Use segredo aleatório longo (>=32 bytes) fora do "
                        "código, ou assinatura assimétrica (RS256/ES256); "
                        "rotacione o segredo e invalide tokens emitidos."))
    missing = [claim for claim in ("aud", "iss") if not payload.get(claim)]
    if missing:
        findings.append(Finding(
            "advanced", "jwt-claims-fracas", "baixa",
            f"JWT de '{identity_name}' sem {'/'.join(missing)}",
            target,
            "Sem emissor (iss) e/ou audiência (aud), um token emitido "
            "para outro serviço/ambiente pode ser aceito aqui "
            "(confusão entre serviços).",
            remediation="Emita e valide iss/aud estritamente em cada API.",
            confidence="provavel"))
    if str(payload.get("role", "")).lower() in ("admin", "root") or \
            payload.get("admin") is True or payload.get("is_admin") is True:
        findings.append(Finding(
            "advanced", "jwt-privilegio-no-token", "info",
            f"JWT de '{identity_name}' carrega privilégio no payload",
            target,
            "Papel administrativo embutido no token: confirme que o "
            "servidor revalida o papel no banco (revogação/rebaixamento "
            "precisa valer antes do token expirar).",
            confidence="provavel"))
    return findings


# --------------------------------------------------------------------------
# Desserialização (detecção passiva)
# --------------------------------------------------------------------------

_SERIALIZED = [
    ("java", re.compile(r"rO0AB[A-Za-z0-9+/=]{8,}"),
     "blob Java serializado (magic AC ED)"),
    ("php", re.compile(r"O:\d+:\"[A-Za-z_\\\\][\w\\\\]*\":\d+:\{"),
     "objeto PHP serializado"),
    ("pickle", re.compile(r"(?:gASV|gAJ|KGRw|\(dp\d)"),
     "pickle Python (base64)"),
    ("dotnet", re.compile(r"AAEAAAD/////[A-Za-z0-9+/=]{8,}"),
     "BinaryFormatter .NET"),
]


def detect_serialized(text: str) -> List[str]:
    """Tipos de blob serializado presentes no texto (sem enviar nada)."""
    return [name for name, pattern, _ in _SERIALIZED
            if pattern.search(text or "")]


# --------------------------------------------------------------------------
# Scanner
# --------------------------------------------------------------------------

GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql"]
XML_PATHS = ["/api/xml", "/xml", "/api/import", "/soap"]
JSON_PATHS = ["/api/config", "/api/settings", "/api/profile"]


class AdvancedScanner:
    def __init__(self, base_url: str, fetch: Fetch,
                 jwt_tokens: Optional[Dict[str, str]] = None,
                 config: Optional[dict] = None,
                 nosql_targets: Optional[List[dict]] = None):
        self.base_url = base_url.rstrip("/")
        self.fetch = fetch
        self.jwt_tokens = jwt_tokens or {}
        self.config = config or {}
        self.nosql_targets = nosql_targets or []
        self.checks = set(self.config.get("checks") or [
            "jwt", "graphql", "xxe", "prototype-pollution",
            "deserialization", "oauth", "host-header", "nosql"])
        self.token = secrets.token_hex(4)

    # -- helpers ------------------------------------------------------------
    def _get(self, path: str, headers: Optional[dict] = None) -> Response:
        return self.fetch(self.base_url + path, "GET", None, headers or {})

    def _post(self, path: str, body: str, content_type: str) -> Response:
        return self.fetch(self.base_url + path, "POST", None, {},
                          raw_body=body, content_type=content_type)

    def _paths(self, key: str, default: List[str]) -> List[str]:
        paths = self.config.get(key) or default
        return [str(p) for p in paths][:MAX_PATHS]

    # -- GraphQL --------------------------------------------------------------
    def check_graphql(self) -> List[Finding]:
        findings: List[Finding] = []
        for path in self._paths("graphql_paths", GRAPHQL_PATHS):
            probe = self._post(path, json.dumps(
                {"query": "{__typename}"}), "application/json")
            if probe.status is None or "__typename" not in (probe.body or ""):
                continue
            intro = self._post(path, json.dumps({"query":
                "{__schema{queryType{name} mutationType{name} "
                "types{name}}}"}), "application/json")
            if "__schema" in (intro.body or "") and \
                    '"types"' in (intro.body or ""):
                findings.append(Finding(
                    "advanced", "graphql-introspection", "media",
                    f"GraphQL com introspection habilitada em {path}", path,
                    "A introspection expõe todo o schema (tipos, campos, "
                    "mutações) para qualquer chamador — mapa completo da "
                    "API para o atacante.",
                    evidence=redact(intro.body or "", 200),
                    remediation="Desabilite introspection em produção e "
                                "exija autenticação/autorização por campo."))
            batch = self._post(path, json.dumps(
                [{"query": "{__typename}"}, {"query": "{__typename}"}]),
                "application/json")
            try:
                batched = json.loads(batch.body or "")
            except ValueError:
                batched = None
            if isinstance(batched, list) and len(batched) == 2:
                findings.append(Finding(
                    "advanced", "graphql-batching", "baixa",
                    f"GraphQL aceita batching em {path}", path,
                    "Requisições em lote permitem multiplicar tentativas "
                    "(login, enumeração) furando rate-limit por requisição.",
                    remediation="Desabilite batching ou conte cada operação "
                                "do lote no rate-limit; limite profundidade "
                                "e complexidade da query.",
                    confidence="provavel"))
            suggestion = self._post(path, json.dumps({"query":
                "{amxCampoInexistente}"}), "application/json")
            if "did you mean" in (suggestion.body or "").lower():
                findings.append(Finding(
                    "advanced", "graphql-sugestoes", "baixa",
                    f"GraphQL vaza sugestões de campo em {path}", path,
                    "Erros com 'Did you mean...?' revelam nomes reais de "
                    "campos mesmo com introspection desligada.",
                    remediation="Desabilite sugestões de campo em produção.",
                    confidence="provavel"))
            break  # um endpoint GraphQL basta
        return findings

    # -- XXE ------------------------------------------------------------------
    def check_xxe(self) -> List[Finding]:
        findings: List[Finding] = []
        marker = f"AMX-XXE-{self.token}"
        payload = ('<?xml version="1.0"?>'
                   f'<!DOCTYPE amx [<!ENTITY amx "{marker}">]>'
                   "<amx><valor>&amx;</valor></amx>")
        for path in self._paths("xml_paths", XML_PATHS):
            resp = self._post(path, payload, "application/xml")
            if resp.status and marker in (resp.body or "") and \
                    "&amx;" not in (resp.body or ""):
                findings.append(Finding(
                    "advanced", "xxe", "alta",
                    f"Parser XML expande entidades (XXE) em {path}", path,
                    "O parser processou o DOCTYPE e expandiu a entidade "
                    "interna de prova. Com entidade externa, isso vira "
                    "leitura de arquivo local e SSRF.",
                    evidence=redact(resp.body or "", 200),
                    remediation="Desabilite DTD/entidades externas no "
                                "parser XML (disallow-doctype ou "
                                "resolve_entities=False)."))
        return findings

    # -- Prototype pollution ----------------------------------------------------
    def check_prototype_pollution(self) -> List[Finding]:
        findings: List[Finding] = []
        marker = f"amx-pp-{self.token}"
        for path in self._paths("json_paths", JSON_PATHS):
            before = self._get(path)
            if before.status is None or before.status in (404, 410):
                continue
            if marker in (before.body or ""):
                continue
            self._post(path, json.dumps(
                {"__proto__": {"amxPolluted": marker}}),
                "application/json")
            after = self._get(path)
            if marker in (after.body or ""):
                findings.append(Finding(
                    "advanced", "prototype-pollution", "alta",
                    f"Prototype pollution persistente em {path}", path,
                    "O marcador injetado via __proto__ persistiu e voltou "
                    "numa leitura posterior: o merge de objetos aceita "
                    "poluir o protótipo global (bypass de auth, DoS, RCE "
                    "em cadeias Node).",
                    evidence=redact(after.body or "", 200),
                    remediation="Rejeite __proto__/constructor/prototype "
                                "em merges; use Object.create(null), "
                                "Map ou validação de schema estrita."))
        return findings

    # -- Desserialização + host-header (passivos sobre GET /) ------------------
    def check_passive(self) -> List[Finding]:
        findings: List[Finding] = []
        if "deserialization" in self.checks:
            resp = self._get("/")
            haystack = (resp.body or "") + " " + " ".join(
                str(v) for v in (resp.headers or {}).values())
            for kind in detect_serialized(haystack):
                findings.append(Finding(
                    "advanced", f"desserializacao-{kind}", "media",
                    f"Blob serializado ({kind}) exposto ao cliente", "/",
                    "Dado serializado trafegando para o cliente costuma "
                    "voltar e ser desserializado no servidor — vetor "
                    "clássico de RCE com gadget chain.",
                    remediation="Não exponha objetos serializados; use "
                                "JSON assinado (HMAC) ou sessão no "
                                "servidor. Nunca desserialize entrada "
                                "não confiável.",
                    confidence="provavel"))
        if "host-header" in self.checks:
            resp = self._get("/", headers={
                "X-Forwarded-Host": EVIL_HOST, "X-Host": EVIL_HOST})
            location = resp.location_full or ""
            if EVIL_HOST in (resp.body or "") or EVIL_HOST in location:
                findings.append(Finding(
                    "advanced", "host-header-injection", "media",
                    "X-Forwarded-Host refletido na resposta", "/",
                    "O host forjado volta na resposta: envenena cache "
                    "compartilhado e links de redefinição de senha "
                    "gerados a partir do Host.",
                    evidence=redact((resp.body or "") + " " + location, 200),
                    remediation="Ignore X-Forwarded-Host fora de proxy "
                                "confiável; valide Host contra allowlist; "
                                "gere links absolutos de configuração."))
        return findings

    # -- OAuth/OIDC ---------------------------------------------------------------
    def check_oauth(self) -> List[Finding]:
        findings: List[Finding] = []
        discovery_path = str(self.config.get(
            "oauth_discovery", "/.well-known/openid-configuration"))
        resp = self._get(discovery_path)
        try:
            doc = json.loads(resp.body or "")
        except ValueError:
            return findings
        if not isinstance(doc, dict) or not doc.get("authorization_endpoint"):
            return findings
        methods = doc.get("code_challenge_methods_supported") or []
        if "S256" not in methods:
            findings.append(Finding(
                "advanced", "oauth-sem-pkce", "media",
                "OIDC sem PKCE S256 anunciado", discovery_path,
                "code_challenge_methods_supported não inclui S256: "
                "clientes públicos ficam expostos a interceptação do "
                "authorization code.",
                remediation="Exija PKCE (S256) para todos os clientes.",
                confidence="provavel"))
        response_types = doc.get("response_types_supported") or []
        if any("token" in str(rt) for rt in response_types):
            findings.append(Finding(
                "advanced", "oauth-implicit", "media",
                "OIDC anuncia fluxo implícito (token no fragmento)",
                discovery_path,
                "Implicit flow vaza access token em URL/histórico/logs; "
                "a prática atual é authorization code + PKCE.",
                remediation="Desabilite response_type token/id_token "
                            "sem code.",
                confidence="provavel"))
        grants = doc.get("grant_types_supported") or []
        if "password" in grants:
            findings.append(Finding(
                "advanced", "oauth-password-grant", "baixa",
                "OIDC anuncia password grant (ROPC)", discovery_path,
                "Coletar senha do usuário no cliente quebra MFA/SSO e "
                "normaliza phishing.",
                remediation="Remova o grant password; use code + PKCE.",
                confidence="provavel"))
        endpoint = str(doc["authorization_endpoint"])
        parsed = urllib.parse.urlparse(endpoint)
        base_host = urllib.parse.urlparse(self.base_url).netloc
        if parsed.netloc == base_host:
            query = urllib.parse.urlencode({
                "client_id": "amx-teste", "response_type": "code",
                "redirect_uri": f"https://{EVIL_HOST}/callback",
                "scope": "openid", "state": self.token})
            probe = self.fetch(
                endpoint + ("&" if "?" in endpoint else "?") + query,
                "GET", None, {})
            location = probe.location_full or ""
            if urllib.parse.urlparse(location).netloc == EVIL_HOST:
                findings.append(Finding(
                    "advanced", "oauth-redirect-aberto", "alta",
                    "OAuth aceita redirect_uri externo arbitrário",
                    parsed.path or endpoint,
                    "O authorization endpoint redirecionou para host "
                    "controlado pelo atacante: roubo de code/token via "
                    "link de login forjado.",
                    evidence=redact(location, 200),
                    remediation="Valide redirect_uri por igualdade exata "
                                "contra a lista registrada do cliente."))
        return findings

    # -- NoSQL injection ------------------------------------------------------------
    def check_nosql(self) -> List[Finding]:
        findings: List[Finding] = []
        for target in self.nosql_targets[:10]:
            path = str(target.get("path", "/"))
            params = {str(k): str(v)
                      for k, v in (target.get("params") or {}).items()}
            for param, value in list(params.items())[:5]:
                baseline = self._get(path + "?" + urllib.parse.urlencode(
                    {**params, param: f"amx-inexistente-{self.token}"}))
                operator = self._get(path + "?" + urllib.parse.urlencode(
                    {**params, f"{param}[$ne]": f"amx-{self.token}"}))
                if operator.status != 200:
                    continue
                grew = len(operator.body or "") > \
                    max(40, len(baseline.body or "") * 1.5)
                changed = baseline.status != 200 or \
                    similarity(baseline.body, operator.body) < 0.7
                if not (grew and changed):
                    continue
                replay = self._get(path + "?" + urllib.parse.urlencode(
                    {**params, f"{param}[$ne]": f"amx-{self.token}"}))
                if replay.status != 200 or \
                        similarity(operator.body, replay.body) < 0.7:
                    continue
                findings.append(Finding(
                    "advanced", "nosql-injection", "alta",
                    f"NoSQL injection provável em {path}?{param}=",
                    f"{path}?{param}=",
                    "O operador $ne retornou dados onde um valor "
                    "inexistente não retornava (confirmado em replay): "
                    "a entrada vira operador de consulta (bypass de "
                    "login/enumeração).",
                    evidence=redact(operator.body or "", 200),
                    remediation="Force tipos (string) e rejeite chaves com "
                                "$/ponto; use consultas parametrizadas e "
                                "validação de schema.",
                    confidence="provavel"))
                break
        return findings

    def run(self) -> List[Finding]:
        findings: List[Finding] = []
        if "jwt" in self.checks:
            for name, token in self.jwt_tokens.items():
                findings.extend(analyze_jwt_advanced(token, name))
        if "graphql" in self.checks:
            findings.extend(self.check_graphql())
        if "xxe" in self.checks:
            findings.extend(self.check_xxe())
        if "prototype-pollution" in self.checks:
            findings.extend(self.check_prototype_pollution())
        findings.extend(self.check_passive())
        if "oauth" in self.checks:
            findings.extend(self.check_oauth())
        if "nosql" in self.checks:
            findings.extend(self.check_nosql())
        return findings
