"""Baseline e diff: comparar a matriz de hoje com a de uma execução anterior.

Uso típico em CI: grave o baseline uma vez (--baseline-out) e, nas execuções
seguintes, compare (--baseline). Regressão = célula que não era vulnerável e
passou a ser. É o que transforma teste pontual em trava de regressão.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Dict, List

from . import __version__
from .core import Cell


def baseline_document(cells: List[Cell], base_url: str) -> dict:
    return {
        "tool": "authz-matrix",
        "version": __version__,
        "base_url": base_url,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "cells": [
            {"endpoint": c.endpoint, "identity": c.identity,
             "check": c.check, "verdict": c.verdict}
            for c in sorted(cells, key=lambda c: c.key)
        ],
    }


def load_baseline(text: str) -> Dict[str, str]:
    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"baseline não é JSON válido: {exc}")
    if not isinstance(doc, dict) or doc.get("tool") != "authz-matrix":
        raise ValueError("arquivo não parece um baseline do authz-matrix")
    result = {}
    for cell in doc.get("cells") or []:
        key = f"{cell.get('endpoint')}|{cell.get('identity')}|{cell.get('check')}"
        result[key] = str(cell.get("verdict", ""))
    if not result:
        raise ValueError("baseline sem células")
    return result


@dataclass
class Diff:
    regressions: List[Cell]     # virou vulnerável
    fixed: List[Cell]           # era vulnerável, não é mais
    new_cells: List[Cell]       # não existia no baseline
    removed_keys: List[str]     # existia e sumiu da matriz

    @property
    def has_regression(self) -> bool:
        return bool(self.regressions)


def diff_against(cells: List[Cell], baseline: Dict[str, str]) -> Diff:
    regressions, fixed, new_cells = [], [], []
    current_keys = set()
    for cell in cells:
        current_keys.add(cell.key)
        before = baseline.get(cell.key)
        if before is None:
            new_cells.append(cell)
        elif before != "vulnerable" and cell.verdict == "vulnerable":
            regressions.append(cell)
        elif before == "vulnerable" and cell.verdict != "vulnerable":
            fixed.append(cell)
    removed = sorted(set(baseline) - current_keys)
    return Diff(regressions=regressions, fixed=fixed,
                new_cells=new_cells, removed_keys=removed)


def baseline_document_suite(cells, base_url, findings) -> dict:
    """Baseline v2: células da matriz + achados da suíte (chave+severidade)."""
    doc = baseline_document(cells, base_url)
    doc["findings"] = [
        {"key": f.key, "severity": f.severity}
        for f in sorted(findings, key=lambda f: f.key)
        if f.severity != "info"
    ]
    return doc


def load_baseline_findings(text: str) -> Dict[str, str]:
    """Chaves de achados do baseline (vazio em baseline antigo v1)."""
    try:
        doc = json.loads(text)
    except ValueError as exc:
        raise ValueError(f"baseline não é JSON válido: {exc}")
    if not isinstance(doc, dict) or doc.get("tool") != "authz-matrix":
        raise ValueError("arquivo não parece um baseline do authz-matrix")
    return {str(f.get("key")): str(f.get("severity", ""))
            for f in doc.get("findings") or []}


@dataclass
class FindingsDiff:
    regressions: List = None   # achados novos (não estavam no baseline)
    fixed_keys: List[str] = None

    def __post_init__(self):
        if self.regressions is None:
            self.regressions = []
        if self.fixed_keys is None:
            self.fixed_keys = []

    @property
    def has_regression(self) -> bool:
        return bool(self.regressions)


def diff_findings(findings, baseline: Dict[str, str]) -> FindingsDiff:
    current = {f.key: f for f in findings if f.severity != "info"}
    regressions = [f for key, f in sorted(current.items())
                   if key not in baseline]
    fixed = sorted(set(baseline) - set(current))
    return FindingsDiff(regressions=regressions, fixed_keys=fixed)
