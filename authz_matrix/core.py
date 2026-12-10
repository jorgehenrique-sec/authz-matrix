"""Modelos, configuração, redação de evidência e limites anti-abuso."""

from __future__ import annotations

import difflib
import json
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

ALLOWED_METHODS = {"GET", "HEAD"}
CHECKS = ("bola", "bfla", "bopla")
MAX_ENDPOINTS = 100
MAX_IDENTITIES = 8
MAX_REQUESTS_HARD = 5000
DEFAULT_MAX_REQUESTS = 500
PROTECTED_STATUSES = {401, 403, 404}
SIMILARITY_THRESHOLD = 0.85
BODY_LIMIT = 65536

# Hierarquia de papéis padrão; papéis fora da lista valem como "user",
# salvo se a configuração definir "role_ranks".
DEFAULT_ROLE_RANKS = {"anonymous": 0, "anon": 0, "user": 1, "usuario": 1,
                      "manager": 2, "gerente": 2, "admin": 3, "root": 4}

# Campos que uma identidade sem privilégio não deveria ver no objeto alheio.
DEFAULT_SENSITIVE_FIELDS = [
    "password", "password_hash", "senha", "token", "access_token",
    "refresh_token", "secret", "api_key", "private_key", "cpf", "cnpj",
    "rg", "ssn", "credit_card", "card_number", "cartao", "cvv",
    "salary", "salario", "internal_notes", "notas_internas",
]
# Campos que NENHUMA identidade deveria receber numa resposta de leitura,
# nem o próprio dono (exposição excessiva de dados — BOPLA).
NEVER_RETURN_FIELDS = {
    "password", "password_hash", "senha", "secret", "api_key",
    "private_key", "refresh_token",
}


@dataclass
class Identity:
    name: str
    role: str = "user"
    # header -> NOME da variável de ambiente. Credencial nunca vai no arquivo.
    headers_env: Dict[str, str] = field(default_factory=dict)

    @property
    def anonymous(self) -> bool:
        return self.role in ("anonymous", "anon") and not self.headers_env


@dataclass
class Endpoint:
    name: str
    url_template: str                 # pode conter {id} ou {param}
    method: str = "GET"
    owner_id: str = ""                # id do objeto do dono (BOLA/BOPLA)
    owner_identity: str = ""          # nome da identidade dona do objeto
    checks: List[str] = field(default_factory=list)   # vazio = inferir
    requires_role: str = ""           # papel mínimo da função (BFLA)
    sensitive_fields: List[str] = field(default_factory=list)
    owner_marker: str = ""            # texto que só aparece nos dados do dono
    param_values: Dict[str, str] = field(default_factory=dict)
    public: bool = False              # conteúdo público: similaridade não é achado
    # Matchers estilo AuthMatrix/ZAP: regex que força o veredito da célula.
    forbid_regex: str = ""            # casou => acesso negado (protected)
    allow_regex: str = ""             # casou => acesso concedido (vulnerable*)

    def url(self) -> str:
        url = self.url_template
        if self.owner_id:
            url = url.replace("{id}", str(self.owner_id))
        for key, value in self.param_values.items():
            url = url.replace("{" + key + "}", str(value))
        return url

    def unresolved_params(self) -> List[str]:
        return re.findall(r"\{([^{}]+)\}", self.url())

    def effective_checks(self) -> List[str]:
        if self.checks:
            return list(self.checks)
        inferred = []
        if "{id}" in self.url_template or self.owner_id:
            inferred += ["bola", "bopla"]
        if self.requires_role:
            inferred.append("bfla")
        return inferred or ["bfla"]


@dataclass
class Config:
    base_url: str
    identities: List[Identity]
    endpoints: List[Endpoint]
    role_ranks: Dict[str, int] = field(default_factory=dict)
    max_requests: int = DEFAULT_MAX_REQUESTS
    # Seções da suíte completa (recon/injection/fuzz/cve), validadas na CLI.
    suite: dict = field(default_factory=dict)

    def rank(self, role: str) -> int:
        ranks = {**DEFAULT_ROLE_RANKS, **self.role_ranks}
        return ranks.get(str(role).lower(), 1)

    def identity(self, name: str) -> Optional[Identity]:
        for ident in self.identities:
            if ident.name == name:
                return ident
        return None

    def planned_requests(self) -> int:
        return len(self.endpoints) * len(self.identities)


@dataclass
class Response:
    status: Optional[int]
    body: str = ""
    error: str = ""
    location: str = ""   # destino de redirect 3xx (só caminho, sem query)
    headers: dict = field(default_factory=dict)  # nomes em minúsculas
    elapsed: float = 0.0          # segundos da requisição (SQLi/CMDi tempo)
    location_full: str = ""       # Location completo (open redirect)


@dataclass
class Cell:
    """Uma célula da matriz: identidade × endpoint × verificação."""
    endpoint: str
    identity: str
    check: str            # bola | bfla | bopla
    verdict: str          # vulnerable | protected | expected | inconclusive | error
    detail: str
    status: Optional[int] = None
    baseline_status: Optional[int] = None
    similarity: float = 0.0
    evidence: str = ""    # trecho redigido, nunca credencial/dado pessoal

    @property
    def key(self) -> str:
        return f"{self.endpoint}|{self.identity}|{self.check}"


# --------------------------------------------------------------------------
# Configuração
# --------------------------------------------------------------------------

_ENV_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _headers_env(value, where: str) -> Dict[str, str]:
    value = value or {}
    if not isinstance(value, dict):
        raise ValueError(f"{where} deve ser um objeto header -> variável de ambiente")
    for header, env_name in value.items():
        if not _ENV_NAME.fullmatch(str(env_name)):
            raise ValueError(
                f"{where}.{header}: informe o NOME da variável de ambiente, "
                "nunca o valor da credencial")
    return {str(k): str(v) for k, v in value.items()}


def _endpoint(raw: dict, i: int) -> Endpoint:
    if not isinstance(raw, dict):
        raise ValueError(f"endpoint {i}: deve ser um objeto")
    method = str(raw.get("method", "GET")).upper()
    if method not in ALLOWED_METHODS:
        raise ValueError(
            f"endpoint {i}: método {method} não permitido "
            "(apenas GET/HEAD — ferramenta somente leitura)")
    template = str(raw.get("url_template") or raw.get("path") or "")
    if not template.startswith("/"):
        raise ValueError(f"endpoint {i}: url_template deve começar com /")
    checks = [str(c).lower() for c in (raw.get("checks") or [])]
    unknown = [c for c in checks if c not in CHECKS]
    if unknown:
        raise ValueError(f"endpoint {i}: verificações desconhecidas {unknown} "
                         f"(use {', '.join(CHECKS)})")
    ep = Endpoint(
        name=str(raw.get("name") or f"endpoint-{i + 1}"),
        url_template=template,
        method=method,
        owner_id=str(raw.get("owner_id", "")),
        owner_identity=str(raw.get("owner_identity", "")),
        checks=checks,
        requires_role=str(raw.get("requires_role", "")),
        sensitive_fields=[str(f).lower() for f in (raw.get("sensitive_fields") or [])],
        owner_marker=str(raw.get("owner_marker", "")),
        param_values={str(k): str(v) for k, v in (raw.get("param_values") or {}).items()},
        public=bool(raw.get("public", False)),
        forbid_regex=str(raw.get("forbid_regex", "")),
        allow_regex=str(raw.get("allow_regex", "")),
    )
    for label, pattern in (("forbid_regex", ep.forbid_regex),
                           ("allow_regex", ep.allow_regex)):
        if pattern:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(f"endpoint {i}: {label} inválido: {exc}")
    if "bola" in ep.effective_checks() and not ep.owner_id \
            and "{id}" in template:
        raise ValueError(f"endpoint {i} ({ep.name}): BOLA exige owner_id")
    missing = ep.unresolved_params()
    if missing:
        raise ValueError(f"endpoint {i} ({ep.name}): parâmetros sem valor "
                         f"{missing} — informe owner_id/param_values")
    return ep


def _legacy_to_matrix(data: dict) -> dict:
    """Aceita o formato do api-access-control-tester (dono × outra conta)."""
    identities = [
        {"name": "dono", "role": "user",
         "headers_env": data.get("owner_headers_env") or {}},
        {"name": "outra-conta", "role": "user",
         "headers_env": data.get("other_headers_env") or {}},
    ]
    endpoints = []
    for raw in data.get("endpoints") or []:
        ep = dict(raw)
        ep["owner_identity"] = "dono"
        ep.setdefault("checks", ["bola"])
        endpoints.append(ep)
    return {"base_url": data.get("base_url"), "identities": identities,
            "endpoints": endpoints}


def validate_config(data: dict) -> Config:
    if not isinstance(data, dict):
        raise ValueError("configuração deve ser um objeto JSON")
    if "identities" not in data and "owner_headers_env" in data:
        data = _legacy_to_matrix(data)

    base_url = str(data.get("base_url", "")).rstrip("/")
    if not base_url.startswith(("http://", "https://")):
        raise ValueError("base_url deve começar com http:// ou https://")

    raw_identities = data.get("identities") or []
    if len(raw_identities) < 2:
        raise ValueError("informe ao menos duas identidades "
                         "(ex.: dono e outra conta; admin/anônimo são opcionais)")
    if len(raw_identities) > MAX_IDENTITIES:
        raise ValueError(f"máximo de {MAX_IDENTITIES} identidades por execução")
    identities: List[Identity] = []
    seen = set()
    for i, raw in enumerate(raw_identities):
        if not isinstance(raw, dict) or not raw.get("name"):
            raise ValueError(f"identidade {i}: campo name é obrigatório")
        name = str(raw["name"])
        if name in seen:
            raise ValueError(f"identidade duplicada: {name}")
        seen.add(name)
        role = str(raw.get("role", "user")).lower()
        headers = _headers_env(raw.get("headers_env"), f"identities[{name}].headers_env")
        if role in ("anonymous", "anon") and headers:
            raise ValueError(f"identidade {name}: anônimo não pode ter headers")
        identities.append(Identity(name=name, role=role, headers_env=headers))

    raw_endpoints = data.get("endpoints") or []
    if not raw_endpoints:
        raise ValueError("informe ao menos um endpoint")
    if len(raw_endpoints) > MAX_ENDPOINTS:
        raise ValueError(f"máximo de {MAX_ENDPOINTS} endpoints por execução")
    endpoints = [_endpoint(raw, i) for i, raw in enumerate(raw_endpoints)]

    names = {ident.name for ident in identities}
    for ep in endpoints:
        if "bola" in ep.effective_checks() or "bopla" in ep.effective_checks():
            if not ep.owner_identity:
                ep.owner_identity = identities[0].name
            if ep.owner_identity not in names:
                raise ValueError(f"endpoint {ep.name}: owner_identity "
                                 f"'{ep.owner_identity}' não existe nas identidades")

    role_ranks = {str(k).lower(): int(v)
                  for k, v in (data.get("role_ranks") or {}).items()}
    max_requests = int(data.get("max_requests", DEFAULT_MAX_REQUESTS))
    if max_requests < 1 or max_requests > MAX_REQUESTS_HARD:
        raise ValueError(f"max_requests deve ficar entre 1 e {MAX_REQUESTS_HARD}")

    suite = {name: data[name] for name in
             ("recon", "injection", "fuzz", "cve", "hunter", "advanced",
              "crawl", "templates", "edge", "authn", "xss", "websocket",
              "modules")
             if name in data}
    config = Config(base_url=base_url, identities=identities,
                    endpoints=endpoints, role_ranks=role_ranks,
                    max_requests=max_requests, suite=suite)
    planned = config.planned_requests()
    if planned > max_requests:
        raise ValueError(
            f"a matriz geraria {planned} requisições, acima do limite de "
            f"{max_requests} (anti-abuso). Reduza endpoints/identidades ou "
            "aumente max_requests conscientemente.")
    return config


# --------------------------------------------------------------------------
# Comparação e redação de evidência
# --------------------------------------------------------------------------

# Chaves/valores voláteis removidos antes de comparar corpos (técnica dos
# comparadores de replay): sem isso, timestamp/request-id derruba a
# similaridade e gera falso negativo.
VOLATILE_KEYS = {
    "timestamp", "created_at", "updated_at", "request_id", "trace_id",
    "csrf", "csrf_token", "_token", "nonce", "etag", "server_time",
    "generated_at", "expires_at", "session_id",
}
_VOLATILE_TEXT = [
    re.compile(r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?\b"),
    re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I),
    re.compile(r"(?i)(csrf|nonce|_token)[\"']?\s*[:=]\s*[\"'][^\"']*[\"']"),
]


def _strip_volatile(node):
    if isinstance(node, dict):
        return {k: _strip_volatile(v) for k, v in node.items()
                if str(k).lower() not in VOLATILE_KEYS}
    if isinstance(node, list):
        return [_strip_volatile(v) for v in node]
    return node


def normalize_body(body: str) -> str:
    text = (body or "")[:BODY_LIMIT]
    try:
        return json.dumps(_strip_volatile(json.loads(text)),
                          sort_keys=True, ensure_ascii=False)
    except (ValueError, TypeError):
        out = text
        for pattern in _VOLATILE_TEXT:
            out = pattern.sub("<volatil>", out)
        return re.sub(r"\s+", " ", out).strip().lower()


# Detector de enforcement (conceito do Autorize): HTTP 200 com página/mensagem
# de negação ou login NÃO é acesso concedido — evita falso positivo clássico.
ENFORCEMENT_PATTERNS = [
    re.compile(p, re.I) for p in (
        r"access denied", r"acesso negado", r"unauthorized", r"não autorizado",
        r"nao autorizado", r"permission denied", r"sem permissão",
        r"sem permissao", r"forbidden", r"proibido",
        r"please (log ?in|sign ?in)", r"faça login", r"faca login",
        r"session expired", r"sessão expirada", r"sessao expirada",
        r'"error"\s*:\s*"(unauthorized|forbidden|access denied)"',
    )
]
_LOGIN_PATH = re.compile(r"(?i)/(login|signin|sign-in|auth|entrar)(/|$|\?)")


def looks_like_enforcement(resp: "Response") -> str:
    """Retorna o motivo se a resposta indica negação/login; '' caso contrário."""
    if resp.status in (301, 302, 303, 307, 308) and resp.location:
        if _LOGIN_PATH.search(resp.location):
            return f"redirect para login ({resp.location})"
        return f"redirect HTTP {resp.status} para {resp.location}"
    body = (resp.body or "")[:8000]
    for pattern in ENFORCEMENT_PATTERNS:
        if pattern.search(body):
            return "corpo contém mensagem de negação/login"
    return ""


def similarity(a: str, b: str) -> float:
    na, nb = normalize_body(a), normalize_body(b)
    if not na or not nb:
        return 0.0
    return difflib.SequenceMatcher(None, na, nb).ratio()


_REDACTIONS = [
    (re.compile(r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}"),
     "[JWT REDIGIDO]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer [REDIGIDO]"),
    (re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+"), "[email redigido]"),
    (re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"), "[CPF redigido]"),
    (re.compile(r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b"), "[CNPJ redigido]"),
    (re.compile(r"\b(?:\d[ -]?){13,19}\b"), "[número longo redigido]"),
    (re.compile(r"\b[A-Fa-f0-9]{32,}\b"), "[hash/token redigido]"),
    (re.compile(r"\b[A-Za-z0-9+/=_-]{40,}\b"), "[token redigido]"),
]
_FIELDS_ALT = "|".join(DEFAULT_SENSITIVE_FIELDS)
_SENSITIVE_KEY = re.compile(
    r"(?i)(\"(?:" + _FIELDS_ALT + r")\"|(?:" + _FIELDS_ALT + r"))"
    r"\s*[:=]\s*(\"[^\"]*\"|'[^']*'|[^\s,}\]]+)")


def redact(text: str, limit: int = 300) -> str:
    """Trecho de evidência seguro para relatório: sem segredo nem dado pessoal."""
    out = re.sub(r"\s+", " ", (text or "")).strip()
    out = _SENSITIVE_KEY.sub(lambda m: f"{m.group(1)}: [REDIGIDO]", out)
    # Linha estilo .env (CHAVE=valor) e URL com credencial: valor nunca sai.
    out = re.sub(r"\b([A-Z][A-Z0-9_]{2,})=\S+", r"\1=[REDIGIDO]", out)
    out = re.sub(r"(\w+://)[^\s/@:]+(?::[^\s/@]*)?@", r"\1[REDIGIDO]@", out)
    for pattern, replacement in _REDACTIONS:
        out = pattern.sub(replacement, out)
    if len(out) > limit:
        out = out[:limit].rstrip() + "…"
    return out


def find_sensitive_fields(body: str, fields: List[str]) -> List[str]:
    """Nomes de campos sensíveis presentes (com valor) num JSON, em qualquer nível.

    Retorna só os NOMES dos campos — valores nunca entram no relatório.
    """
    wanted = {f.lower() for f in fields}
    found: List[str] = []
    try:
        parsed = json.loads(body or "")
    except (ValueError, TypeError):
        return found

    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if str(key).lower() in wanted and value not in (None, "", [], {}):
                    if str(key).lower() not in found:
                        found.append(str(key).lower())
                walk(value)
        elif isinstance(node, list):
            for item in node[:50]:
                walk(item)

    walk(parsed)
    return found
