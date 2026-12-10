"""Importação de endpoints a partir de uma especificação OpenAPI 3 (JSON).

Gera a lista de endpoints somente leitura (GET/HEAD) para a matriz:
- caminho com parâmetro  -> candidato a BOLA/BOPLA (precisa de owner_id);
- caminho /admin ou extensão x-required-role -> candidato a BFLA;
- propriedades sensíveis no schema de resposta 200 -> sensitive_fields.

YAML não é lido (sem dependências externas): converta para JSON antes,
ex.: `python3 -c 'import yaml,json,sys; json.dump(yaml.safe_load(open(sys.argv[1])), open(sys.argv[2],"w"))' openapi.yaml openapi.json`
"""

from __future__ import annotations

import re
from typing import Dict, List

from .core import DEFAULT_SENSITIVE_FIELDS

_PARAM = re.compile(r"\{([^{}]+)\}")


def _resolve(spec: dict, node):
    """Resolve $ref local (#/components/...) com limite de profundidade."""
    depth = 0
    while isinstance(node, dict) and "$ref" in node and depth < 10:
        ref = str(node["$ref"])
        if not ref.startswith("#/"):
            return {}
        current = spec
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(current, dict) or part not in current:
                return {}
            current = current[part]
        node = current
        depth += 1
    return node if isinstance(node, dict) else {}


def _schema_properties(spec: dict, schema) -> List[str]:
    schema = _resolve(spec, schema)
    props = list((schema.get("properties") or {}).keys())
    for key in ("allOf", "anyOf", "oneOf"):
        for sub in schema.get(key) or []:
            props += _schema_properties(spec, sub)
    items = schema.get("items")
    if items:
        props += _schema_properties(spec, items)
    return props


def _sensitive_in_response(spec: dict, operation: dict) -> List[str]:
    responses = operation.get("responses") or {}
    ok = _resolve(spec, responses.get("200") or responses.get("201") or {})
    found = []
    for media in (ok.get("content") or {}).values():
        for prop in _schema_properties(spec, (media or {}).get("schema") or {}):
            if prop.lower() in DEFAULT_SENSITIVE_FIELDS and prop.lower() not in found:
                found.append(prop.lower())
    return found


def endpoints_from_openapi(spec: dict, owner_id: str = "",
                           owner_identity: str = "",
                           param_values: Dict[str, str] | None = None) -> List[dict]:
    """Retorna endpoints no formato da configuração do authz-matrix."""
    if not isinstance(spec, dict) or "paths" not in spec:
        raise ValueError("especificação OpenAPI inválida: falta o objeto 'paths'")
    param_values = param_values or {}
    endpoints: List[dict] = []
    for path, item in sorted((spec.get("paths") or {}).items()):
        item = _resolve(spec, item)
        for method in ("get", "head"):
            operation = item.get(method)
            if not isinstance(operation, dict):
                continue
            params = _PARAM.findall(path)
            template = path
            values = {}
            if len(params) == 1:
                template = path.replace("{" + params[0] + "}", "{id}")
            else:
                for param in params:
                    if param in param_values:
                        values[param] = str(param_values[param])
            checks: List[str] = []
            if params:
                checks += ["bola", "bopla"]
            required_role = str(operation.get("x-required-role") or
                                item.get("x-required-role") or "")
            if not required_role and re.search(r"(^|/)admin(/|$)", path):
                required_role = "admin"
            if required_role:
                checks.append("bfla")
            if not checks:
                checks = ["bopla"]
            name = str(operation.get("operationId") or
                       operation.get("summary") or f"{method.upper()} {path}")
            endpoint = {
                "name": name,
                "url_template": template,
                "method": method.upper(),
                "checks": checks,
            }
            if params and len(params) == 1:
                endpoint["owner_id"] = str(owner_id)
            if values:
                endpoint["param_values"] = values
            if owner_identity:
                endpoint["owner_identity"] = owner_identity
            if required_role:
                endpoint["requires_role"] = required_role
            sensitive = _sensitive_in_response(spec, operation)
            if sensitive:
                endpoint["sensitive_fields"] = sensitive
            endpoints.append(endpoint)
    if not endpoints:
        raise ValueError("nenhum endpoint GET/HEAD encontrado na especificação")
    return endpoints


def base_url_from_openapi(spec: dict) -> str:
    servers = spec.get("servers") or []
    if servers and isinstance(servers[0], dict):
        return str(servers[0].get("url", "")).rstrip("/")
    return ""
