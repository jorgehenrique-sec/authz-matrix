"""Exportação SARIF 2.1.0 (GitHub Code Scanning / Azure DevOps / IDEs).

Converte células vulneráveis da matriz, achados de superfície e achados
da suíte para o formato que o GitHub entende nativamente: upload via
``github/codeql-action/upload-sarif`` e os achados aparecem na aba
Security do repositório, com fingerprint estável para deduplicação
entre execuções (mesmo achado não vira alerta novo a cada scan).
"""

from __future__ import annotations

import hashlib
import json
from typing import List

from . import __version__
from .findings import sort_findings

_LEVEL = {"critica": "error", "alta": "error", "media": "warning",
          "baixa": "note", "info": "note"}
# security-severity (0-10) é o que o GitHub usa para ordenar/filtrar.
_SCORE = {"critica": "9.5", "alta": "8.0", "media": "5.5",
          "baixa": "3.0", "info": "1.0"}


def _fingerprint(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()[:32]


def _rule(rule_id: str, name: str, severity: str, help_text: str) -> dict:
    return {
        "id": rule_id,
        "name": name.replace("-", "_").replace(" ", "_")[:80],
        "shortDescription": {"text": name[:200]},
        "fullDescription": {"text": help_text[:1000] or name},
        "help": {"text": help_text[:2000] or name},
        "defaultConfiguration": {"level": _LEVEL.get(severity, "warning")},
        "properties": {"security-severity": _SCORE.get(severity, "5.5"),
                       "tags": ["security", "authz-matrix"]},
    }


def _result(rule_id: str, severity: str, message: str, uri: str,
            key: str) -> dict:
    return {
        "ruleId": rule_id,
        "level": _LEVEL.get(severity, "warning"),
        "message": {"text": message[:2000]},
        "locations": [{"physicalLocation": {
            "artifactLocation": {"uri": uri or "/"}}}],
        "partialFingerprints": {"authzMatrixKey": _fingerprint(key)},
    }


def to_sarif(config, cells, surface=None, findings=None) -> str:
    rules: dict = {}
    results: List[dict] = []

    def add(rule_id, name, severity, help_text, message, uri, key):
        if rule_id not in rules:
            rules[rule_id] = _rule(rule_id, name, severity, help_text)
        results.append(_result(rule_id, severity, message, uri, key))

    for cell in cells or []:
        if cell.verdict != "vulnerable":
            continue
        add(f"authz/{cell.check}", f"{cell.check.upper()} — autorização",
            "alta",
            "Identidade sem privilégio acessou recurso/função alheia. "
            "Confira dono/papel no servidor em toda requisição.",
            f"{cell.check.upper()} em {cell.endpoint} como "
            f"'{cell.identity}': {cell.detail}",
            cell.endpoint, cell.key)
    for item in surface or []:
        severity = getattr(item, "severity", "media")
        if severity == "info":
            continue
        check = getattr(item, "check", "surface")
        add(f"surface/{check}", getattr(item, "title", check), severity,
            getattr(item, "detail", ""),
            f"{getattr(item, 'title', check)}: "
            f"{getattr(item, 'detail', '')}",
            config.base_url, f"surface|{check}|{item.title}")
    for finding in sort_findings(findings or []):
        if finding.severity == "info":
            continue
        uri = finding.target
        if uri.startswith("/"):
            uri = config.base_url.rstrip("/") + uri
        add(f"{finding.module}/{finding.check}", finding.title,
            finding.severity,
            (finding.detail + " " + finding.remediation).strip(),
            f"{finding.title} — {finding.detail} "
            f"(confiança: {finding.confidence})",
            uri, finding.key)

    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "authz-matrix",
                "version": __version__,
                "informationUri":
                    "https://github.com/jorgehenrique-sec/authz-matrix",
                "rules": list(rules.values()),
            }},
            "results": results,
            "properties": {"base_url": config.base_url},
        }],
    }
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"
