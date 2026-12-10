"""Templates de checks declarativos (conceito Nuclei, formato JSON).

A força do Nuclei não é o binário — é a comunidade escrever checks sem
compilar nada. Aqui o template é JSON validado: requisição GET/HEAD
same-origin + matchers (status, corpo, header, regex). Sem código do
template executando, sem método de escrita, sem header de credencial:
extensível sem virar vetor. Templates próprios via ``--templates``
(arquivo ou diretório), filtro por ``--template-tags``.

Matchers de conteúdo são o ponto: ``/.git/config`` só vira achado se o
corpo tiver ``[core]`` — muito menos falso positivo que status 200.
"""

from __future__ import annotations

import json
import re
import secrets
import urllib.parse
from pathlib import Path
from typing import Callable, Dict, List

from .core import Response, redact
from .findings import SEVERITIES, Finding

MAX_TEMPLATES_HARD = 500
_ALLOWED_METHODS = {"GET", "HEAD"}
_FORBIDDEN_HEADERS = {"authorization", "cookie", "host", "content-length"}
_ID = re.compile(r"[a-z0-9][a-z0-9._-]{1,80}")


def validate_template(raw: dict, where: str = "template") -> dict:
    if not isinstance(raw, dict):
        raise ValueError(f"{where}: deve ser um objeto JSON")
    tid = str(raw.get("id", "")).lower()
    if not _ID.fullmatch(tid):
        raise ValueError(f"{where}: id inválido {tid!r} (a-z, 0-9, ._- )")
    request = raw.get("request") or {}
    method = str(request.get("method", "GET")).upper()
    if method not in _ALLOWED_METHODS:
        raise ValueError(f"{where} ({tid}): método {method} não permitido "
                         "(templates são somente leitura: GET/HEAD)")
    path = str(request.get("path", ""))
    if not path.startswith("/") or "://" in path:
        raise ValueError(f"{where} ({tid}): path deve ser relativo e "
                         "começar com / (same-origin sempre)")
    headers = {str(k): str(v) for k, v in
               (request.get("headers") or {}).items()}
    bad = [h for h in headers if h.lower() in _FORBIDDEN_HEADERS]
    if bad:
        raise ValueError(f"{where} ({tid}): headers proibidos {bad} "
                         "(template não injeta credencial nem Host)")
    severity = str(raw.get("severity", "media")).lower()
    if severity not in SEVERITIES:
        raise ValueError(f"{where} ({tid}): severity inválida {severity!r}")
    matchers = raw.get("matchers") or {}
    if not isinstance(matchers, dict) or not matchers:
        raise ValueError(f"{where} ({tid}): informe ao menos um matcher")
    for key in ("body_regex",):
        if matchers.get(key):
            try:
                re.compile(str(matchers[key]))
            except re.error as exc:
                raise ValueError(f"{where} ({tid}): {key} inválido: {exc}")
    return {
        "id": tid,
        "name": str(raw.get("name") or tid),
        "severity": severity,
        "tags": [str(t).lower() for t in (raw.get("tags") or [])],
        "request": {"method": method, "path": path, "headers": headers},
        "matchers": matchers,
        "remediation": str(raw.get("remediation", "")),
        "description": str(raw.get("description", "")),
    }


def load_templates(path: str = "") -> List[dict]:
    """Embutidos (sem path) ou arquivo/diretório JSON do operador."""
    if not path:
        data = Path(__file__).with_name("data") / "templates.json"
        doc = json.loads(data.read_text(encoding="utf-8"))
        raws = doc["templates"] if isinstance(doc, dict) else doc
        return [validate_template(r, "embutido") for r in raws]
    target = Path(path)
    files = sorted(target.glob("*.json")) if target.is_dir() else [target]
    templates: List[dict] = []
    for file in files:
        doc = json.loads(file.read_text(encoding="utf-8"))
        raws = doc["templates"] if isinstance(doc, dict) and \
            "templates" in doc else [doc]
        templates += [validate_template(r, str(file)) for r in raws]
    if len(templates) > MAX_TEMPLATES_HARD:
        raise ValueError(f"máximo de {MAX_TEMPLATES_HARD} templates "
                         "por execução (anti-abuso)")
    ids = [t["id"] for t in templates]
    if len(set(ids)) != len(ids):
        raise ValueError("templates com id duplicado")
    return templates


def _matches(matchers: dict, resp: Response, marker: str) -> bool:
    """Todos os matchers presentes precisam casar (AND, como no Nuclei)."""
    if resp.status is None:
        return False
    statuses = matchers.get("status")
    if statuses and resp.status not in [int(s) for s in statuses]:
        return False
    body = (resp.body or "").replace(marker, "{{marker}}")
    for needle in matchers.get("body_contains") or []:
        if str(needle) not in body:
            return False
    for needle in matchers.get("body_not_contains") or []:
        if str(needle) in body:
            return False
    if matchers.get("body_regex") and not re.search(
            str(matchers["body_regex"]), body, re.I | re.S):
        return False
    headers = {str(k).lower(): str(v)
               for k, v in (resp.headers or {}).items()}
    for name, needle in (matchers.get("header_contains") or {}).items():
        if str(needle).lower() not in headers.get(str(name).lower(), "").lower():
            return False
    return True


def run_templates(base_url: str, fetch: Callable[..., Response],
                  templates: List[dict] = None,
                  tags: List[str] = None) -> List[Finding]:
    base = base_url.rstrip("/")
    templates = templates if templates is not None else load_templates()
    if tags:
        wanted = {t.lower() for t in tags}
        templates = [t for t in templates if wanted & set(t["tags"])]
    findings: List[Finding] = []
    for template in templates[:MAX_TEMPLATES_HARD]:
        marker = "amx" + secrets.token_hex(6)
        request = template["request"]
        path = request["path"].replace("{{marker}}", marker)
        headers = {k: v.replace("{{marker}}", marker)
                   for k, v in request["headers"].items()}
        resp = fetch(base + path, request["method"], None, headers)
        if not _matches(template["matchers"], resp, marker):
            continue
        findings.append(Finding(
            "templates", template["id"], template["severity"],
            template["name"],
            urllib.parse.urlparse(base + path).path,
            template["description"] or
            "Template casou todos os matchers (status + conteúdo).",
            evidence=redact(resp.body[:300]),
            remediation=template["remediation"] or
            "Remova/restrinja o recurso e reteste com o mesmo template."))
    return findings
