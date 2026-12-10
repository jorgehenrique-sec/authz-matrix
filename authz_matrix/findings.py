"""Achado genérico da suíte (recon, injeção, fuzzing, CVE, superfície).

Um único modelo para todos os módulos novos permite relatório, nota,
baseline/diff e exit code unificados. Evidência sempre redigida na origem.
"""

from __future__ import annotations

from dataclasses import dataclass

SEVERITIES = ("critica", "alta", "media", "baixa", "info")
SEVERITY_RANK = {name: i for i, name in enumerate(reversed(SEVERITIES))}
# Peso para a nota A–F: achado crítico derruba a nota sozinho.
SEVERITY_WEIGHT = {"critica": 40, "alta": 20, "media": 8, "baixa": 3, "info": 0}


@dataclass
class Finding:
    module: str       # recon | injection | fuzz | cve | surface
    check: str        # xss | sqli-error | porta-aberta | cve-2021-41773 ...
    severity: str     # critica | alta | media | baixa | info
    title: str
    target: str       # URL, host:porta ou parâmetro testado
    detail: str
    evidence: str = ""        # trecho redigido
    remediation: str = ""
    confidence: str = "confirmado"  # confirmado | provavel | versao

    @property
    def key(self) -> str:
        return f"{self.module}|{self.check}|{self.target}"

    def to_dict(self) -> dict:
        return {"module": self.module, "check": self.check,
                "severity": self.severity, "title": self.title,
                "target": self.target, "detail": self.detail,
                "evidence": self.evidence, "remediation": self.remediation,
                "confidence": self.confidence}


def sort_findings(findings):
    return sorted(findings,
                  key=lambda f: (-SEVERITY_RANK.get(f.severity, 0),
                                 f.module, f.check, f.target))
