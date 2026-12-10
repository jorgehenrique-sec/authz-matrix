"""UX de terminal: banner, cores ANSI, progresso, dashboard e wizard.

Sem dependências: ANSI puro, respeitando ``NO_COLOR`` e terminais sem
TTY (saída redirecionada sai limpa, pronta para log/CI).
"""

from __future__ import annotations

import os
import sys
import urllib.parse
from typing import Callable, Dict, List, Optional

from . import __version__
from .ai import severity_counts

SEV_LABEL = {"critica": "CRÍTICA", "alta": "ALTA", "media": "MÉDIA",
             "baixa": "BAIXA", "info": "INFO"}
SEV_ANSI = {"critica": "95", "alta": "91", "media": "93",
            "baixa": "33", "info": "90"}
GRADE_ANSI = {"A": "92", "B": "32", "C": "93", "D": "33", "F": "91",
              "-": "90"}


class Palette:
    """Cores ANSI ligáveis/desligáveis (NO_COLOR, --no-color, sem TTY)."""

    def __init__(self, enabled: Optional[bool] = None, stream=None):
        if enabled is None:
            stream = stream if stream is not None else sys.stdout
            enabled = (not os.environ.get("NO_COLOR")
                       and bool(getattr(stream, "isatty", lambda: False)()))
        self.enabled = bool(enabled)

    def paint(self, text: str, code: str) -> str:
        if not self.enabled:
            return text
        return f"\033[{code}m{text}\033[0m"

    def bold(self, text: str) -> str:
        return self.paint(text, "1")

    def dim(self, text: str) -> str:
        return self.paint(text, "2")

    def severity(self, severity: str, text: Optional[str] = None) -> str:
        return self.paint(text or SEV_LABEL.get(severity, severity.upper()),
                          "1;" + SEV_ANSI.get(severity, "0"))

    def grade(self, grade: str) -> str:
        return self.paint(grade, "1;" + GRADE_ANSI.get(grade, "0"))


BANNER_ART = r"""
   ___         __  __                    __       _
  / _ | __ __ / /_/ /  ___  ___  ___ _  / /______(_)__ __
 / __ |/ // // __/ _ \/ _ \/___/ /  ' \/ _ / __/ __/ / \ /
/_/ |_|\_,_/ \__/_//_/\___/    /_/_/_/\_,_/\__/_/ /_/_\_\
"""


def banner(palette: Optional[Palette] = None) -> str:
    palette = palette or Palette()
    art = palette.paint(BANNER_ART.strip("\n"), "1;36")
    tagline = palette.dim(
        f"  pentest autorizado com IA embutida · v{__version__} · "
        "só em alvos próprios/autorizados")
    return f"{art}\n{tagline}\n"


def progress_bar(done: int, total: int, width: int = 28,
                 palette: Optional[Palette] = None) -> str:
    palette = palette or Palette(enabled=False)
    total = max(total, 1)
    filled = min(width, round(width * done / total))
    bar = "█" * filled + "░" * (width - filled)
    pct = round(100 * done / total)
    return f"[{palette.paint(bar, '36')}] {done}/{total} ({pct}%)"


class Progress:
    """Progresso por módulo: linha viva no TTY, silencioso fora dele."""

    def __init__(self, steps: List[str], palette: Optional[Palette] = None,
                 stream=None):
        self.steps = list(steps)
        self.palette = palette or Palette()
        self.stream = stream if stream is not None else sys.stderr
        self.done = 0
        self.active = bool(getattr(self.stream, "isatty",
                                   lambda: False)())

    def step(self, label: str) -> None:
        self.done += 1
        if not self.active:
            return
        bar = progress_bar(self.done - 1, len(self.steps),
                           palette=self.palette)
        self.stream.write(f"\r{bar}  {label}…".ljust(78))
        self.stream.flush()

    def finish(self) -> None:
        if not self.active:
            return
        bar = progress_bar(len(self.steps), len(self.steps),
                           palette=self.palette)
        self.stream.write(f"\r{bar}  concluído".ljust(78) + "\n")
        self.stream.flush()


def severity_table(priorities: List[dict],
                   palette: Optional[Palette] = None) -> str:
    palette = palette or Palette(enabled=False)
    counts = severity_counts(priorities)
    total = max(sum(counts.values()), 1)
    lines = [palette.bold("Achados por severidade")]
    for severity in ("critica", "alta", "media", "baixa", "info"):
        count = counts[severity]
        bar = "█" * round(24 * count / total)
        lines.append(
            f"  {palette.severity(severity):<22} {count:>3}  "
            f"{palette.paint(bar, SEV_ANSI[severity])}")
    return "\n".join(lines)


def grade_badge(grade: str, palette: Optional[Palette] = None) -> str:
    palette = palette or Palette(enabled=False)
    box = [f"╔{'═' * 15}╗", f"║  NOTA:  {grade}     ║",
           f"╚{'═' * 15}╝"]
    return "\n".join(palette.paint(line, "1;" + GRADE_ANSI.get(grade, "0"))
                     for line in box)


def render_dashboard(base_url: str, grade: str, priorities: List[dict],
                     resumo: str = "", fonte: str = "",
                     palette: Optional[Palette] = None,
                     top: int = 8) -> str:
    """Resumo final bonito no terminal (o que o usuário vê primeiro)."""
    palette = palette or Palette()
    lines = [banner(palette),
             f"  Alvo: {palette.bold(base_url)}",
             "",
             grade_badge(grade, palette),
             "",
             severity_table(priorities, palette),
             ""]
    if priorities:
        lines.append(palette.bold(f"Corrija primeiro (top {min(top, len(priorities))})"))
        for item in priorities[:top]:
            lines.append(
                f"  {item['prioridade']:>2}. "
                f"{palette.severity(item.get('severity', 'info'))} "
                f"{item.get('title', '')} "
                f"{palette.dim('· ' + str(item.get('target', '')))}")
        if len(priorities) > top:
            lines.append(palette.dim(
                f"      … e mais {len(priorities) - top} no relatório"))
        lines.append("")
    if resumo:
        lines.append(palette.bold("Resumo executivo")
                     + (palette.dim(f"  ({fonte})") if fonte else ""))
        for paragraph in resumo.split("\n"):
            lines.append(f"  {paragraph}")
        lines.append("")
    return "\n".join(lines)


# --------------------------------------------------------------------------
# Wizard guiado (zero arquivo manual)
# --------------------------------------------------------------------------

MODE_MODULES = {
    "rapido": ["surface", "cve"],
    "completo": ["crawl", "authn", "xss", "websocket", "mcp", "surface",
                 "recon", "injection", "advanced",
                 "fuzz", "hunter", "templates", "edge", "origin",
                 "evasion", "cve"],
    "autorizacao": ["authz", "surface"],
}


def answers_to_plan(answers: Dict[str, str]) -> dict:
    """Respostas do wizard -> plano executável (função pura, testável).

    Retorna {"target", "modules", "config"|None}: com endpoint+tokens o
    plano traz a config completa da matriz; sem isso, roda por --target.
    """
    target = (answers.get("target") or "").strip()
    parsed = urllib.parse.urlparse(target)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("URL deve ser http(s) completa, ex.: "
                         "https://api.exemplo.com")
    if str(answers.get("authorized", "")).strip().lower() not in (
            "sim", "s", "yes", "y"):
        raise ValueError("sem confirmação de autorização não há teste: "
                         "rode só em alvo próprio ou autorizado")
    mode = (answers.get("mode") or "completo").strip().lower()
    if mode not in MODE_MODULES:
        raise ValueError(f"modo desconhecido {mode!r} "
                         f"(use {', '.join(MODE_MODULES)})")
    modules = list(MODE_MODULES[mode])
    base = f"{parsed.scheme}://{parsed.netloc}"
    config = None
    endpoint = (answers.get("endpoint") or "").strip()
    if endpoint:
        if not endpoint.startswith("/"):
            endpoint = "/" + endpoint
        owner_token_env = (answers.get("owner_token_env")
                           or "OWNER_TOKEN").strip()
        other_token_env = (answers.get("other_token_env")
                           or "OTHER_TOKEN").strip()
        config = {
            "base_url": base,
            "identities": [
                {"name": "dono", "role": "user",
                 "headers_env": {"Authorization": owner_token_env}},
                {"name": "outra-conta", "role": "user",
                 "headers_env": {"Authorization": other_token_env}},
                {"name": "anonimo", "role": "anonymous"},
            ],
            "endpoints": [{
                "name": "recurso do dono",
                "url_template": endpoint,
                "owner_id": (answers.get("owner_id") or "1").strip(),
                "owner_identity": "dono",
                "checks": ["bola", "bopla"],
            }],
            "modules": modules,
        }
        if "authz" not in modules:
            modules.insert(0, "authz")
    return {"target": target, "modules": modules, "config": config,
            "mode": mode}


def run_wizard(input_fn: Callable[[str], str] = input,
               output_fn: Callable[[str], None] = print,
               palette: Optional[Palette] = None) -> dict:
    """Perguntas simples no terminal; devolve o plano de answers_to_plan."""
    palette = palette or Palette()
    output_fn(banner(palette))
    output_fn("Vamos montar o teste juntos — sem arquivo de configuração.\n")
    answers: Dict[str, str] = {}
    answers["target"] = input_fn(
        "1) URL do alvo (ex.: https://api.exemplo.com/busca?q=teste): ")
    answers["authorized"] = input_fn(
        "2) O alvo é seu ou você tem autorização expressa? (sim/não): ")
    answers["mode"] = input_fn(
        "3) Modo — rapido, completo ou autorizacao [completo]: ") or "completo"
    endpoint = input_fn(
        "4) Testar autorização entre contas? Informe um endpoint com {id} "
        "(ex.: /api/faturas/{id}) ou Enter para pular: ")
    if endpoint.strip():
        answers["endpoint"] = endpoint
        answers["owner_id"] = input_fn(
            "5) ID de um objeto do dono (ex.: 123): ") or "1"
        answers["owner_token_env"] = input_fn(
            "6) Variável de ambiente do token do dono [OWNER_TOKEN]: "
        ) or "OWNER_TOKEN"
        answers["other_token_env"] = input_fn(
            "7) Variável de ambiente do token da outra conta "
            "[OTHER_TOKEN]: ") or "OTHER_TOKEN"
    plan = answers_to_plan(answers)
    output_fn("\nPlano montado: módulos "
              + ", ".join(plan["modules"])
              + (" + matriz de autorização" if plan["config"] else "")
              + ". Rodando…\n")
    return plan
