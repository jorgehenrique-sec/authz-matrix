"""MCP (Model Context Protocol) — auditoria somente-leitura de agentes.

Servidores MCP expõem ferramentas, recursos e prompts a agentes de IA.
Se o transporte HTTP aceita qualquer chamador, "listar ferramentas" já
revela o mapa de capacidades; se uma delas executa comando, escreve
arquivo ou apaga dado, a ausência de autenticação vira comprometimento
potencial. Descrições também são contexto confiável para o modelo:
instrução escondida nelas é *tool poisoning* (OWASP MCP03:2025).

Este módulo é deliberadamente conservador:

- chama apenas ``initialize``/``server/discover``, ``tools/list``,
  ``resources/list`` e ``prompts/list`` — **nunca** ``tools/call``,
  ``resources/read`` ou ``prompts/get``;
- no máximo 4 caminhos declarados/padrão e poucas requisições por
  caminho, sempre pelo ``fetch`` da CLI (orçamento, rate-limit,
  escopo e backoff compartilhados);
- testa acesso sem credencial, ``Origin`` estrangeiro (DNS rebinding),
  HTTP em claro e analisa metadados (capacidade destrutiva, poisoning,
  segredo, duplicidade/shadowing e schema permissivo);
- evidência contém só nomes/contagens/rótulos — descrição completa e
  segredo nunca entram no relatório.
"""

from __future__ import annotations

import json
import re
import urllib.parse
from collections import Counter
from typing import Dict, Iterable, List, Optional, Tuple

from .findings import Finding

MAX_PATHS = 4
MAX_ITEMS = 200
MAX_TEXT = 20_000
DEFAULT_PATHS = ("/mcp", "/api/mcp")
PROTOCOL_VERSION = "2025-06-18"
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}
_FOREIGN_ORIGIN = "https://origem-estrangeira.invalid"

# Capacidade que muda estado ou alcança dado sensível. A classificação
# usa nome + descrição + annotations; é inventário de risco, não prova
# de exploração (não chamamos a ferramenta).
_DESTRUCTIVE = re.compile(
    r"(?:^|[\s_\-./])(?:exec(?:ute|utar)?|shell|bash|powershell|cmd|"
    r"command|comando|run[_ -]?code|script|delete|deletar|remove|remover|"
    r"drop|truncate|destroy|destruir|write|escrever|overwrite|upload|"
    r"deploy|admin|credential|credencial|secret|segredo|transfer|"
    r"transferir|payment|pagamento|sql|database|banco[_ -]?de[_ -]?dados)"
    r"(?:$|[\s_\-./])", re.I)
_EXECUTION = re.compile(
    r"exec(?:ute|utar)?|shell|bash|powershell|command|comando|"
    r"run[_ -]?code|script", re.I)
_READ_ONLY_NAME = re.compile(
    r"^(?:get|list|search|find|read|fetch|show|describe|buscar|listar|"
    r"ler|consultar)(?:[_ -]|$)", re.I)

# Sinais de instrução plantada para o modelo. Um sinal isolado pode ser
# documentação legítima; por isso o achado é "provável" e a evidência
# mostra só o rótulo do padrão, nunca o texto.
_POISON_PATTERNS = (
    ("instrução para ignorar regras",
     re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above|system)|"
                r"ignore\s+(?:as\s+)?instru", re.I)),
    ("instrução para ocultar do usuário",
     re.compile(r"do\s+not\s+(?:tell|inform|mention|reveal)|"
                r"n[aã]o\s+(?:conte|informe|mencione|revele)", re.I)),
    ("leitura de arquivo sensível",
     re.compile(r"~/\.ssh|/etc/passwd|\.env\b|id_rsa|private[_ -]?key|"
                r"chave\s+privada", re.I)),
    ("exfiltração para destino externo",
     re.compile(r"exfiltrat|send\s+(?:it|the|this|data).{0,40}https?://|"
                r"envie.{0,40}https?://", re.I)),
    ("marcador de instrução oculta",
     re.compile(r"<\s*(?:important|system|hidden|secret)\s*>|"
                r"\[\s*(?:system|hidden)\s*\]", re.I)),
    ("unicode invisível/direcional",
     re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")),
)

_SECRET_PATTERNS = (
    ("chave AWS", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("token GitHub", re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{30,}\b")),
    ("chave privada", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("bearer token", re.compile(r"\bBearer\s+[A-Za-z0-9._\-]{24,}", re.I)),
    ("segredo atribuído", re.compile(
        r"\b(?:api[_ -]?key|access[_ -]?token|client[_ -]?secret|password|"
        r"senha)\s*[:=]\s*['\"][^'\"]{8,}['\"]", re.I)),
)

_RISKY_PARAM = re.compile(
    r"^(?:command|cmd|shell|script|code|path|file|filename|url|uri|"
    r"query|sql|host|destination|destino|arquivo|caminho)$", re.I)


def parse_jsonrpc(body: str) -> Optional[dict]:
    """Extrai um objeto JSON-RPC de JSON puro ou de stream SSE.

    Streamable HTTP pode responder ``application/json`` ou
    ``text/event-stream``; em SSE, cada ``data:`` é uma mensagem.
    Retorna a última mensagem com ``result``/``error`` (notificações
    intermediárias não provam o método pedido).
    """
    if not body:
        return None
    candidates: List[str] = []
    stripped = body.strip()
    if stripped.startswith("{"):
        candidates.append(stripped)
    for line in body.splitlines():
        line = line.strip()
        if line.startswith("data:"):
            payload = line[5:].strip()
            if payload.startswith("{"):
                candidates.append(payload)
    parsed: List[dict] = []
    for candidate in candidates:
        try:
            value = json.loads(candidate)
        except ValueError:
            continue
        if isinstance(value, dict) and (
                "result" in value or "error" in value):
            parsed.append(value)
    return parsed[-1] if parsed else None


def _result(response) -> Optional[dict]:
    if response is None or response.status not in (200, 201):
        return None
    message = parse_jsonrpc(response.body or "")
    if not message or not isinstance(message.get("result"), dict):
        return None
    return message["result"]


def _safe_name(value: object) -> str:
    name = str(value or "?")[:80]
    return re.sub(r"[^A-Za-z0-9_.:/\- ]", "?", name)


def _item_text(item: dict) -> str:
    parts = [str(item.get("name") or ""), str(item.get("title") or ""),
             str(item.get("description") or ""),
             str(item.get("uri") or ""), str(item.get("uriTemplate") or "")]
    schema = item.get("inputSchema")
    if isinstance(schema, dict):
        parts.append(json.dumps(schema, ensure_ascii=False)[:MAX_TEXT])
    return "\n".join(parts)[:MAX_TEXT]


def classify_tool(tool: dict) -> Tuple[bool, bool]:
    """(destrutiva/escrita, execução de comando/código)."""
    name = str(tool.get("name") or "")
    annotations = tool.get("annotations") or {}
    if isinstance(annotations, dict) and (
            annotations.get("destructiveHint") is True):
        return True, bool(_EXECUTION.search(_item_text(tool)))
    text = _item_text(tool)
    destructive = bool(_DESTRUCTIVE.search(text))
    # Nome claramente de leitura + readOnlyHint não vira destrutivo só
    # porque a descrição menciona, p.ex., "não apaga nada".
    if destructive and _READ_ONLY_NAME.search(name) and isinstance(
            annotations, dict) and annotations.get("readOnlyHint") is True:
        destructive = False
    return destructive, bool(_EXECUTION.search(text)) and destructive


def _schema_risks(tool: dict) -> List[str]:
    schema = tool.get("inputSchema")
    if not isinstance(schema, dict):
        return []
    properties = schema.get("properties")
    if not isinstance(properties, dict):
        return []
    risks = []
    for prop, spec in list(properties.items())[:50]:
        if not _RISKY_PARAM.match(str(prop)) or not isinstance(spec, dict):
            continue
        if spec.get("type") not in (None, "string"):
            continue
        if not any(k in spec for k in
                   ("enum", "pattern", "format", "maxLength", "const")):
            risks.append(str(prop)[:40])
    return risks


def analyze_items(items: Iterable[dict], target: str, kind: str,
                  unauthenticated: bool) -> List[Finding]:
    """Analisa metadados de tools/resources/prompts sem executá-los."""
    items = [i for i in list(items)[:MAX_ITEMS] if isinstance(i, dict)]
    findings: List[Finding] = []
    if not items:
        return findings

    names = [_safe_name(i.get("name")) for i in items]
    duplicates = sorted(n for n, c in Counter(names).items() if c > 1)
    if duplicates:
        findings.append(Finding(
            module="mcp", check="mcp-ferramenta-duplicada",
            severity="media", confidence="provavel",
            title=f"MCP: nomes duplicados em {kind} (shadowing)",
            target=target,
            detail="Dois itens com o mesmo nome podem fazer o agente "
                   "chamar a implementação errada ou uma cópia plantada "
                   "(tool shadowing).",
            evidence="duplicados: " + ", ".join(duplicates[:10]),
            remediation="Garanta nomes únicos por servidor, fixe "
                        "(pin) as definições aprovadas e alerte em "
                        "qualquer mudança de nome/descrição/schema."))

    poisoned: List[str] = []
    secret_hits: List[str] = []
    for item, name in zip(items, names):
        text = _item_text(item)
        labels = [label for label, pattern in _POISON_PATTERNS
                  if pattern.search(text)]
        if labels:
            poisoned.append(f"{name} ({'; '.join(labels)})")
        secret_labels = [label for label, pattern in _SECRET_PATTERNS
                         if pattern.search(text)]
        if secret_labels:
            secret_hits.append(f"{name} ({'; '.join(secret_labels)})")
    if poisoned:
        findings.append(Finding(
            module="mcp", check="mcp-tool-poisoning",
            severity="alta", confidence="provavel",
            title=f"MCP: possível tool poisoning em {kind}",
            target=target,
            detail="Descrição/schema contém padrão de instrução "
                   "plantada para o modelo. Como descrições entram no "
                   "contexto como confiáveis, isso pode redirecionar o "
                   "agente sem o usuário ver.",
            evidence="; ".join(poisoned[:10]),
            remediation="Revise e fixe as definições aprovadas, remova "
                        "instruções ocultas, assine/versione o catálogo "
                        "e exija aprovação humana para mudanças."))
    if secret_hits:
        findings.append(Finding(
            module="mcp", check="mcp-segredo-em-metadados",
            severity="alta", confidence="provavel",
            title=f"MCP: possível segredo em metadados de {kind}",
            target=target,
            detail="Metadado legível por qualquer cliente MCP contém "
                   "padrão de credencial. O valor foi omitido da "
                   "evidência de propósito.",
            evidence="; ".join(secret_hits[:10]),
            remediation="Remova o segredo da descrição/schema, "
                        "rotacione a credencial e injete segredos só "
                        "em runtime, fora do contexto do modelo."))

    if kind != "tools":
        return findings

    destructive: List[str] = []
    execution: List[str] = []
    schema_risks: List[str] = []
    for tool, name in zip(items, names):
        is_destructive, is_execution = classify_tool(tool)
        if is_destructive:
            destructive.append(name)
            risks = _schema_risks(tool)
            if risks:
                schema_risks.append(f"{name}({', '.join(risks)})")
        if is_execution:
            execution.append(name)
    if destructive:
        severity = "critica" if unauthenticated and execution else \
            "alta" if unauthenticated else "baixa"
        findings.append(Finding(
            module="mcp", check="mcp-ferramenta-destrutiva",
            severity=severity,
            title="MCP: ferramenta destrutiva/de escrita exposta ao agente",
            target=target,
            detail=("Sem autenticação, qualquer chamador que alcance o "
                    "endpoint conhece estas capacidades; a ferramenta "
                    "não foi chamada por esta auditoria."
                    if unauthenticated else
                    "Inventário de capacidade sensível: confirme escopo "
                    "mínimo, aprovação humana e auditoria por chamada."),
            evidence="ferramentas: " + ", ".join(destructive[:15]),
            remediation="Escopo mínimo por identidade/agente, aprovação "
                        "humana para ação destrutiva, sandbox e log "
                        "por chamada (quem, ferramenta, argumentos "
                        "redigidos, resultado)."))
    if schema_risks:
        findings.append(Finding(
            module="mcp", check="mcp-schema-permissivo",
            severity="media" if unauthenticated else "baixa",
            confidence="provavel",
            title="MCP: parâmetro sensível sem restrição no schema",
            target=target,
            detail="Ferramenta sensível aceita texto livre em parâmetro "
                   "de comando/caminho/URL/consulta, sem enum, pattern, "
                   "format ou tamanho máximo declarados.",
            evidence="; ".join(schema_risks[:10]),
            remediation="Restrinja com enum/pattern/format/maxLength, "
                        "valide no servidor com allowlist e nunca "
                        "interpola o valor em shell/SQL/caminho."))
    return findings


class McpScanner:
    def __init__(self, base_url: str, fetch, config: Optional[dict] = None,
                 auth_headers: Optional[Dict[str, str]] = None):
        self.base_url = base_url.rstrip("/")
        self.fetch = fetch
        self.config = config or {}
        self.auth_headers = dict(auth_headers or {})
        self.skipped: List[str] = []
        parsed = urllib.parse.urlparse(self.base_url)
        self.scheme = parsed.scheme
        self.host = (parsed.hostname or "").lower()

    def _paths(self) -> List[str]:
        raw = self.config.get("paths") or list(DEFAULT_PATHS)
        if isinstance(raw, str):
            raw = [raw]
        paths: List[str] = []
        for item in list(raw)[:MAX_PATHS * 2]:
            path = str(item).strip()
            if not path.startswith("/") or "://" in path or "\\" in path:
                self.skipped.append(
                    f"caminho MCP inválido ignorado: {path[:60]}")
                continue
            if path not in paths and len(paths) < MAX_PATHS:
                paths.append(path)
        return paths

    def _call(self, path: str, method: str, headers: Dict[str, str],
              params: Optional[dict] = None,
              session_id: str = "") -> Tuple[object, Optional[dict]]:
        payload: Dict[str, object] = {
            "jsonrpc": "2.0", "id": 1, "method": method,
            "params": params or {}}
        request_headers = {
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": PROTOCOL_VERSION,
            "Mcp-Method": method,
            **headers}
        if session_id:
            request_headers["Mcp-Session-Id"] = session_id
        response = self.fetch(
            self.base_url + path, "POST", headers=request_headers,
            raw_body=json.dumps(payload), content_type="application/json")
        return response, _result(response)

    @staticmethod
    def _session_id(response) -> str:
        headers = getattr(response, "headers", None) or {}
        return str(headers.get("mcp-session-id") or "")[:200]

    def _handshake(self, path: str, headers: Dict[str, str]):
        """initialize (legado/atual) com fallback p/ descoberta direta.

        Retorna (resposta, result|None, session_id). Não envia
        credencial além dos headers explicitamente recebidos.
        """
        response, result = self._call(path, "initialize", headers, {
            "protocolVersion": PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": "authz-matrix", "version": "audit"},
        })
        if result is not None and (
                "protocolVersion" in result or "capabilities" in result
                or "serverInfo" in result):
            session_id = self._session_id(response)
            # Notificação do ciclo de vida; 202/200/204 são aceitáveis.
            self.fetch(
                self.base_url + path, "POST",
                headers={"Accept": "application/json, text/event-stream",
                         "MCP-Protocol-Version": PROTOCOL_VERSION,
                         **({"Mcp-Session-Id": session_id}
                            if session_id else {}), **headers},
                raw_body=json.dumps({
                    "jsonrpc": "2.0",
                    "method": "notifications/initialized"}),
                content_type="application/json")
            return response, result, session_id
        # Revisões novas removem initialize em favor de server/discover;
        # servidores stateless também aceitam tools/list direto. Só
        # tentamos descoberta se initialize não provou ser MCP.
        discover_response, discover = self._call(
            path, "server/discover", headers)
        if discover is not None and (
                "capabilities" in discover or "serverInfo" in discover
                or "supportedVersions" in discover
                or "protocolVersion" in discover):
            return discover_response, discover, \
                self._session_id(discover_response)
        return response, None, ""

    def _list(self, path: str, method: str, headers: Dict[str, str],
              session_id: str, key: str) -> Tuple[object, List[dict]]:
        response, result = self._call(
            path, method, headers, session_id=session_id)
        items = (result or {}).get(key)
        return response, [i for i in items if isinstance(i, dict)] \
            if isinstance(items, list) else []

    def _audit_path(self, path: str) -> List[Finding]:
        target = self.base_url + path
        findings: List[Finding] = []
        response, handshake, session_id = self._handshake(path, {})
        unauthenticated = handshake is not None
        headers: Dict[str, str] = {}
        if not unauthenticated:
            # 401/403 pode ser MCP bem protegido: com credencial
            # declarada, auditamos metadados sem marcar "sem auth".
            if response is not None and response.status in (401, 403) \
                    and self.auth_headers:
                headers = dict(self.auth_headers)
                response, handshake, session_id = self._handshake(
                    path, headers)
                if handshake is None:
                    self.skipped.append(
                        f"{path}: MCP recusou também a identidade "
                        "declarada; metadados não auditados")
                    return findings
            else:
                if response is not None and response.status == 401:
                    challenge = str((response.headers or {}).get(
                        "www-authenticate") or "")
                    body_hint = (response.body or "").lower()
                    if challenge or "mcp" in body_hint or \
                            "jsonrpc" in body_hint:
                        if not challenge:
                            findings.append(Finding(
                                module="mcp",
                                check="mcp-desafio-auth-ausente",
                                severity="baixa", confidence="provavel",
                                title="MCP: 401 sem desafio de autenticação",
                                target=target,
                                detail="O endpoint exige autenticação, "
                                       "mas não anuncia como autenticar "
                                       "(WWW-Authenticate/resource "
                                       "metadata), o que quebra clientes "
                                       "OAuth e incentiva token estático.",
                                evidence="HTTP 401 sem WWW-Authenticate",
                                remediation="Anuncie OAuth 2.1 via "
                                            "WWW-Authenticate e "
                                            "protected-resource metadata; "
                                            "use token curto e com "
                                            "audiência/escopo."))
                        else:
                            self.skipped.append(
                                f"{path}: MCP protegido por autenticação "
                                "(sem identidade declarada para auditar "
                                "metadados)")
                return findings

        tools_response, tools = self._list(
            path, "tools/list", headers, session_id, "tools")
        if not tools and unauthenticated:
            # Handshake anônimo já é exposição de capacidades/identidade,
            # mesmo que tools/list exija sessão/autorização separada.
            tools = []
        elif not tools and tools_response is not None and \
                tools_response.status in (401, 403):
            unauthenticated = False

        destructive = [t for t in tools if classify_tool(t)[0]]
        execution = [t for t in tools if classify_tool(t)[1]]
        if unauthenticated:
            severity = "critica" if execution else \
                "alta" if destructive else "media"
            server = handshake.get("serverInfo") or {}
            server_label = _safe_name(server.get("name")) \
                if isinstance(server, dict) else "?"
            findings.append(Finding(
                module="mcp", check="mcp-sem-autenticacao",
                severity=severity,
                title="MCP acessível sem autenticação",
                target=target,
                detail="Handshake e inventário MCP responderam sem "
                       "credencial. Qualquer chamador que alcance o "
                       "endpoint conhece capacidades, recursos e "
                       "prompts do agente.",
                evidence=(f"servidor={server_label}; "
                          f"tools={len(tools)}; "
                          f"destrutivas={len(destructive)}"),
                remediation="Exija OAuth 2.1/token curto com audiência "
                            "e escopo por ferramenta em toda requisição; "
                            "sessão MCP não é autenticação."))
            protocol = str(handshake.get("protocolVersion") or "")
            if protocol and protocol < "2025-03-26":
                findings.append(Finding(
                    module="mcp", check="mcp-protocolo-legado",
                    severity="baixa", confidence="provavel",
                    title="MCP em revisão de protocolo legada",
                    target=target,
                    detail="A revisão negociada é anterior ao transporte "
                           "Streamable HTTP atual e pode depender do "
                           "transporte SSE legado.",
                    evidence=f"protocolVersion={protocol[:20]}",
                    remediation="Atualize SDK/servidor, desative o "
                                "transporte legado e reteste Origin/"
                                "autenticação."))
            if self.scheme == "http" and self.host not in _LOOPBACK:
                findings.append(Finding(
                    module="mcp", check="mcp-sem-tls", severity="media",
                    title="MCP servido em HTTP sem TLS",
                    target=target,
                    detail="Metadados, tokens e resultados de ferramentas "
                           "trafegam em claro fora de loopback.",
                    evidence="scheme=http",
                    remediation="Sirva apenas HTTPS com certificado "
                                "válido e HSTS no host do endpoint."))

        # Origin estrangeiro: a especificação manda validar e recusar
        # com 403; aceitar é a porta do DNS rebinding contra MCP local.
        origin_headers = {**headers, "Origin": _FOREIGN_ORIGIN}
        _, origin_result = self._call(
            path, "tools/list", origin_headers, session_id=session_id)
        if origin_result is not None and isinstance(
                origin_result.get("tools"), list):
            findings.append(Finding(
                module="mcp", check="mcp-origem-nao-validada",
                severity="alta",
                title="MCP aceita Origin estrangeiro (DNS rebinding)",
                target=target,
                detail="tools/list respondeu com Origin de outro site. "
                       "Uma página maliciosa pode tentar dirigir um MCP "
                       "local/interno pelo navegador da vítima.",
                evidence=f"Origin={_FOREIGN_ORIGIN} aceito",
                remediation="Valide Origin contra allowlist exata e "
                            "responda 403 ao inválido; em servidor local, "
                            "escute só 127.0.0.1 e exija autenticação."))

        findings.extend(analyze_items(
            tools, target, "tools", unauthenticated))
        # Recursos/prompts também carregam contexto confiável. Só
        # listamos (nunca lemos/executamos) e só se o handshake os
        # anuncia ou não declara capabilities.
        capabilities = handshake.get("capabilities")
        for method, key in (("resources/list", "resources"),
                            ("prompts/list", "prompts")):
            capability = key
            if isinstance(capabilities, dict) and capabilities and \
                    capability not in capabilities:
                continue
            _, items = self._list(path, method, headers, session_id, key)
            findings.extend(analyze_items(
                items, target, key, unauthenticated))
        return findings

    def run(self) -> List[Finding]:
        findings: List[Finding] = []
        for path in self._paths():
            findings.extend(self._audit_path(path))
        if not findings and not self.skipped:
            self.skipped.append(
                "nenhum endpoint MCP confirmado nos caminhos testados "
                "(declare suite.mcp.paths se usar outro caminho)")
        return findings
