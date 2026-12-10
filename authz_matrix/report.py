"""Relatórios em português: Markdown (humano) e JSON (máquina/CI)."""

from __future__ import annotations

import json
from typing import List, Optional

from . import __version__
from .baseline import Diff
from .checks import summarize
from .core import Cell, Config
from .findings import SEVERITY_WEIGHT, sort_findings
from .surface import SurfaceFinding

CHECK_NAMES = {
    "bola": "BOLA — objeto alheio",
    "bfla": "BFLA — função privilegiada",
    "bopla": "BOPLA — propriedade sensível",
}
ICONS = {"vulnerable": "🔴 vulnerável", "protected": "🟢 protegido",
         "expected": "⚪ esperado", "inconclusive": "🟡 inconclusivo",
         "error": "⚪ erro"}
REMEDIATION = {
    "bola": "Verifique no servidor, em toda requisição, se o objeto pertence "
            "ao usuário autenticado (autorização em nível de objeto). Não "
            "confie em IDs imprevisíveis nem em esconder links no cliente.",
    "bfla": "Aplique autorização por papel no servidor em toda rota "
            "privilegiada (deny by default). Esconder o menu no front não "
            "protege a função.",
    "bopla": "Retorne só as propriedades necessárias para cada papel "
             "(allowlist de campos na serialização). Hash de senha, segredo "
             "e dado pessoal sensível nunca devem sair numa leitura.",
}


def grade(cells: List[Cell]) -> str:
    """Nota A–F da matriz, no padrão das outras ferramentas do autor."""
    counts = summarize(cells)
    judged = counts["vulnerable"] + counts["protected"]
    if judged == 0:
        return "-"
    ratio = counts["vulnerable"] / judged
    if counts["vulnerable"] == 0:
        return "A"
    if ratio <= 0.1:
        return "B"
    if ratio <= 0.25:
        return "C"
    if ratio <= 0.5:
        return "D"
    return "F"


def grade_suite(cells, findings) -> str:
    """Nota combinada: matriz + achados da suíte por peso de severidade."""
    if not findings:
        return grade(cells)
    counts = summarize(cells) if cells else {"vulnerable": 0}
    score = counts.get("vulnerable", 0) * 15 + sum(
        SEVERITY_WEIGHT.get(f.severity, 0) for f in findings)
    if score == 0:
        return "A"
    if score <= 10:
        return "B"
    if score <= 30:
        return "C"
    if score <= 70:
        return "D"
    return "F"


MODULE_NAMES = {"hunter": "Caçador de falhas novas",
                "authz": "Autorização (BOLA/BFLA/BOPLA)",
                "authn": "Autenticação e sessão",
                "xss": "XSS armazenado/DOM",
                "websocket": "WebSocket",
                "mcp": "MCP (agentes de IA)",
                "recon": "Reconhecimento (portas/serviços)",
                "injection": "Injeção (XSS/SQLi/SSTI/SSRF/...)",
                "fuzz": "Fuzzing (conteúdo e parâmetros)",
                "cve": "CVEs conhecidas (verificação segura)",
                "surface": "Superfície web/nuvem/API",
                "advanced": "Avançado (JWT/GraphQL/XXE/OAuth/NoSQL)",
                "crawl": "Descoberta (crawler + JS)",
                "templates": "Templates declarativos",
                "origin": "Origem atrás de CDN/WAF",
                "evasion": "Evasão de WAF / virtual hosts",
                "edge": "Borda (WAF/cache)"}
# Ordem de apresentação das seções no relatório Markdown.
MODULE_ORDER = ("hunter", "authn", "xss", "websocket", "mcp", "injection",
                "advanced", "origin", "evasion", "edge", "cve",
                "templates", "fuzz", "crawl", "recon", "surface")
SEV_ICON = {"critica": "🟣", "alta": "🔴", "media": "🟠",
            "baixa": "🟡", "info": "⚪"}


def _findings_markdown(findings, recon) -> List[str]:
    lines: List[str] = []
    if recon:
        open_ports = [r for r in recon if r.state == "open"]
        lines += ["## Reconhecimento", "",
                  f"Portas abertas: {len(open_ports)} de {len(recon)} testadas.",
                  "", "| Porta | Serviço | Produto/Versão | Banner |",
                  "|---|---|---|---|"]
        for r in open_ports:
            version = f"{r.product} {r.version}".strip() or "-"
            banner = (r.banner or "-").replace("|", "\\|")[:90]
            lines.append(f"| {r.port} | {r.service or '-'} | {version} | {banner} |")
        lines.append("")
    ordered = list(MODULE_ORDER) + sorted(
        {f.module for f in (findings or [])} - set(MODULE_ORDER))
    for module in ordered:
        group = [f for f in sort_findings(findings or [])
                 if f.module == module]
        if not group:
            continue
        lines += [f"## {MODULE_NAMES.get(module, module)}", ""]
        for f in group:
            lines.append(f"- {SEV_ICON.get(f.severity, '')} **[{f.severity}] "
                         f"{f.title}** (`{f.target}`, confiança: "
                         f"{f.confidence}): {f.detail}")
            if f.evidence:
                lines.append(f"  - Evidência (redigida): `{f.evidence}`")
            if f.remediation:
                lines.append(f"  - Correção: {f.remediation}")
        lines.append("")
    return lines


def _ai_markdown(ai) -> List[str]:
    if not ai:
        return []
    lines = ["## 🤖 Análise da IA embutida", "",
             f"*Fonte: {ai.get('fonte', 'base-local (offline)')}*", "",
             ai.get("resumo_executivo", ""), ""]
    cadeias = ai.get("cadeias_de_ataque") or []
    if cadeias:
        lines += ["### ⛓️ Cadeias de ataque (trilhas de comprometimento)",
                  "",
                  "Falha isolada subestima o risco: abaixo, achados "
                  "reais desta execução ligados em trilha — a saída de "
                  "um passo é a entrada do próximo.", ""]
        for chain in cadeias:
            lines.append(
                f"{chain.get('prioridade')}. "
                f"{SEV_ICON.get(chain.get('severidade'), '')} "
                f"**[{chain.get('severidade')}] {chain.get('titulo')}**")
            lines.append("   - Trilha: " + " → ".join(
                f"`{p.get('check')}` ({p.get('target')})"
                for p in chain.get("passos") or []))
            if chain.get("impacto"):
                lines.append(f"   - Impacto final: {chain['impacto']}")
            if chain.get("quebra"):
                lines.append(f"   - Quebre aqui: {chain['quebra']}")
            if chain.get("justificativa"):
                lines.append(f"   - {chain['justificativa']}")
        lines.append("")
    prioridades = ai.get("prioridades") or []
    if prioridades:
        lines += ["### Ordem de correção (impacto real)", ""]
        for item in prioridades:
            exp = item.get("explicacao") or {}
            lines.append(
                f"{item.get('prioridade')}. {SEV_ICON.get(item.get('severity'), '')} "
                f"**[{item.get('severity')}] {item.get('title')}** "
                f"(`{item.get('target')}`)")
            if exp.get("o_que_e"):
                lines.append(f"   - O que é: {exp['o_que_e']}")
            if exp.get("impacto"):
                lines.append(f"   - Impacto: {exp['impacto']}")
            if exp.get("correcao"):
                lines.append(f"   - Correção: {exp['correcao']}")
            if exp.get("codigo"):
                lines += ["   - Exemplo:", "     ```",
                          *("     " + l for l in exp["codigo"].split("\n")),
                          "     ```"]
            if exp.get("referencias"):
                lines.append(f"   - Referências: {exp['referencias']}")
        lines.append("")
    return lines


def to_markdown(config: Config, cells: List[Cell],
                diff: Optional[Diff] = None,
                surface: Optional[List[SurfaceFinding]] = None,
                findings=None, recon=None, findings_diff=None,
                ai=None) -> str:
    counts = summarize(cells)
    lines = [
        "# Matriz de autorização e pentest completo — authz-matrix",
        "",
        f"- **Base:** {config.base_url}",
        f"- **Nota:** {grade_suite(cells, findings or [])}",
        f"- **Identidades:** {', '.join(f'{i.name} ({i.role})' for i in config.identities)}",
        f"- **Endpoints:** {len(config.endpoints)} · **Células:** {len(cells)}",
        f"- **Vulneráveis:** {counts['vulnerable']} · "
        f"**Protegidas:** {counts['protected']} · "
        f"**Esperadas:** {counts['expected']} · "
        f"**Inconclusivas:** {counts['inconclusive']} · "
        f"**Erros:** {counts['error']}",
        "",
    ]
    lines += _ai_markdown(ai)
    if diff is not None:
        lines += ["## Comparação com o baseline", ""]
        if diff.regressions:
            lines.append(f"🔴 **{len(diff.regressions)} regressão(ões)** — "
                         "células que viraram vulneráveis:")
            lines += [f"- {c.endpoint} × {c.identity} ({c.check.upper()})"
                      for c in diff.regressions]
        else:
            lines.append("🟢 Sem regressões em relação ao baseline.")
        if diff.fixed:
            lines.append(f"🟢 **{len(diff.fixed)} célula(s) corrigida(s)** "
                         "desde o baseline:")
            lines += [f"- {c.endpoint} × {c.identity} ({c.check.upper()})"
                      for c in diff.fixed]
        if diff.new_cells:
            lines.append(f"⚪ {len(diff.new_cells)} célula(s) nova(s) fora do baseline.")
        if diff.removed_keys:
            lines.append(f"⚪ {len(diff.removed_keys)} célula(s) do baseline "
                         "não existem mais na matriz.")
        lines.append("")

    cell_findings = [c for c in cells if c.verdict == "vulnerable"]
    if cell_findings:
        lines += ["## Achados (priorizados)", ""]
        for check in ("bola", "bfla", "bopla"):
            group = [c for c in cell_findings if c.check == check]
            if not group:
                continue
            lines += [f"### {CHECK_NAMES[check]}", ""]
            for c in group:
                lines.append(f"- **{c.endpoint}** × identidade **{c.identity}** "
                             f"(HTTP {c.status}): {c.detail}")
                if c.evidence:
                    lines.append(f"  - Evidência (redigida): `{c.evidence}`")
            lines += ["", f"**Correção:** {REMEDIATION[check]}", ""]

    if surface:
        sev_icon = {"alta": "🔴", "media": "🟠", "baixa": "🟡", "info": "⚪"}
        lines += ["## Superfície web/nuvem/API", ""]
        for f in surface:
            lines.append(f"- {sev_icon.get(f.severity, '')} **[{f.severity}] "
                         f"{f.title}** ({f.check}): {f.detail}")
            if f.evidence:
                lines.append(f"  - Evidência (redigida): `{f.evidence}`")
        lines.append("")
    if findings_diff is not None:
        lines += ["## Baseline da suíte", ""]
        if findings_diff.regressions:
            lines.append(f"🔴 **{len(findings_diff.regressions)} achado(s) "
                         "novo(s)** desde o baseline:")
            lines += [f"- {f.title} (`{f.target}`)"
                      for f in findings_diff.regressions]
        else:
            lines.append("🟢 Sem achados novos em relação ao baseline.")
        if findings_diff.fixed_keys:
            lines.append(f"🟢 {len(findings_diff.fixed_keys)} achado(s) do "
                         "baseline não aparecem mais.")
        lines.append("")
    lines += _findings_markdown(findings, recon)
    if not cells:
        lines += ["---",
                  f"*Gerado por authz-matrix {__version__}. Evidências "
                  "redigidas. Uso apenas em alvos próprios ou com "
                  "autorização expressa.*"]
        return "\n".join(lines) + "\n"
    lines += ["## Matriz completa", "",
              "| Endpoint | Identidade | Verificação | Veredito | HTTP | Detalhe |",
              "|---|---|---|---|---|---|"]
    for c in cells:
        detail = c.detail.replace("|", "\\|")
        lines.append(f"| {c.endpoint} | {c.identity} | {c.check.upper()} | "
                     f"{ICONS.get(c.verdict, c.verdict)} | {c.status or '-'} | {detail} |")
    lines += [
        "",
        "---",
        f"*Gerado por authz-matrix {__version__}. Evidências redigidas; "
        "valores de campos sensíveis nunca são incluídos. Uso apenas em APIs "
        "próprias ou com autorização expressa.*",
    ]
    return "\n".join(lines) + "\n"


def to_json(config: Config, cells: List[Cell],
            diff: Optional[Diff] = None,
            surface: Optional[List[SurfaceFinding]] = None,
            findings=None, recon=None, findings_diff=None, ai=None) -> str:
    doc = {
        "tool": "authz-matrix",
        "version": __version__,
        "base_url": config.base_url,
        "grade": grade_suite(cells, findings or []),
        "summary": summarize(cells),
        "cells": [
            {"endpoint": c.endpoint, "identity": c.identity, "check": c.check,
             "verdict": c.verdict, "status": c.status,
             "baseline_status": c.baseline_status,
             "similarity": round(c.similarity, 4), "detail": c.detail,
             "evidence": c.evidence}
            for c in cells
        ],
    }
    doc["findings"] = [f.to_dict() for f in sort_findings(findings or [])]
    if ai is not None:
        doc["ai"] = ai
    doc["recon"] = [r.to_dict() for r in (recon or [])]
    if findings_diff is not None:
        doc["findings_diff"] = {
            "regressions": [f.key for f in findings_diff.regressions],
            "fixed": findings_diff.fixed_keys}
    doc["surface"] = [
        {"check": f.check, "severity": f.severity, "title": f.title,
         "detail": f.detail, "evidence": f.evidence}
        for f in (surface or [])
    ]
    if diff is not None:
        doc["diff"] = {
            "regressions": [c.key for c in diff.regressions],
            "fixed": [c.key for c in diff.fixed],
            "new_cells": [c.key for c in diff.new_cells],
            "removed_keys": diff.removed_keys,
        }
    return json.dumps(doc, ensure_ascii=False, indent=2) + "\n"


def to_html(config: Config, cells: List[Cell],
            diff: Optional[Diff] = None,
            surface: Optional[List[SurfaceFinding]] = None,
            findings=None, recon=None, findings_diff=None,
            ai=None) -> str:
    """Relatório HTML premium autocontido: dashboard, gráficos CSS,
    filtros por severidade, tema escuro e versão imprimível. Sem CDN."""
    import html as _html

    from .ai import severity_counts

    counts = summarize(cells)
    esc = _html.escape
    grade_value = grade_suite(cells, findings or [])
    sev_color = {"critica": "#bc8cff", "alta": "#f85149", "media": "#d29922",
                 "baixa": "#e3b341", "info": "#8b949e"}
    sev_label = {"critica": "Crítica", "alta": "Alta", "media": "Média",
                 "baixa": "Baixa", "info": "Info"}
    verdict_color = {"vulnerable": "#f85149", "protected": "#3fb950",
                     "expected": "#8b949e", "inconclusive": "#d29922",
                     "error": "#8b949e"}
    grade_color = {"A": "#3fb950", "B": "#56d364", "C": "#d29922",
                   "D": "#db6d28", "F": "#f85149"}.get(grade_value, "#8b949e")

    prioridades = (ai or {}).get("prioridades") or []
    sev_counts = severity_counts(prioridades) if prioridades else \
        severity_counts([{"severity": f.severity} for f in (findings or [])]
                        + [{"severity": f.severity} for f in (surface or [])]
                        + [{"severity": "alta"} for c in cells
                           if c.verdict == "vulnerable"])
    max_count = max(sev_counts.values() or [1]) or 1
    chart = "\n".join(
        f'<div class="bar-row"><span class="bar-label">{sev_label[s]}</span>'
        f'<div class="bar-track"><div class="bar" style="width:'
        f'{round(100 * sev_counts[s] / max_count)}%;background:{sev_color[s]}">'
        f'</div></div><strong>{sev_counts[s]}</strong></div>'
        for s in ("critica", "alta", "media", "baixa", "info"))

    module_counts: dict = {}
    for item in prioridades:
        module_counts[item.get("module", "?")] = \
            module_counts.get(item.get("module", "?"), 0) + 1
    max_module = max(module_counts.values() or [1]) or 1
    module_chart = "\n".join(
        f'<div class="bar-row"><span class="bar-label">'
        f'{esc(MODULE_NAMES.get(m, m))}</span>'
        f'<div class="bar-track"><div class="bar" style="width:'
        f'{round(100 * n / max_module)}%;background:#58a6ff"></div></div>'
        f'<strong>{n}</strong></div>'
        for m, n in sorted(module_counts.items(), key=lambda kv: -kv[1]))

    ai_html = ""
    if ai:
        cards = []
        for item in prioridades:
            exp = item.get("explicacao") or {}
            sev = item.get("severity", "info")
            code = (f'<pre>{esc(exp["codigo"])}</pre>'
                    if exp.get("codigo") else "")
            cards.append(
                f'<article class="finding" data-severity="{esc(sev)}">'
                f'<header><span class="badge" style="background:'
                f'{sev_color.get(sev, "#8b949e")}">{sev_label.get(sev, sev)}'
                f'</span> <strong>#{item.get("prioridade")} '
                f'{esc(str(item.get("title", "")))}</strong> '
                f'<code>{esc(str(item.get("target", "")))}</code></header>'
                f'<p>{esc(str(item.get("detail", "")))}</p>'
                + (f'<p><strong>O que é:</strong> {esc(exp["o_que_e"])}</p>'
                   if exp.get("o_que_e") else "")
                + (f'<p><strong>Impacto:</strong> {esc(exp["impacto"])}</p>'
                   if exp.get("impacto") else "")
                + (f'<p><strong>Correção:</strong> {esc(exp["correcao"])}</p>'
                   if exp.get("correcao") else "")
                + code
                + (f'<p class="refs">{esc(exp["referencias"])}</p>'
                   if exp.get("referencias") else "")
                + "</article>")
        filters = "".join(
            f'<button class="filter" data-filter="{s}">'
            f'{sev_label[s]} ({sev_counts[s]})</button>'
            for s in ("critica", "alta", "media", "baixa", "info"))
        chain_cards = []
        for chain in (ai.get("cadeias_de_ataque") or []):
            sev = chain.get("severidade", "info")
            trilha = " → ".join(
                f"<code>{esc(str(p.get('check', '')))}</code>"
                for p in chain.get("passos") or [])
            chain_cards.append(
                f'<article class="finding" data-severity="{esc(sev)}">'
                f'<header><span class="badge" style="background:'
                f'{sev_color.get(sev, "#8b949e")}">'
                f'{sev_label.get(sev, sev)}</span> <strong>'
                f'⛓️ {esc(str(chain.get("titulo", "")))}</strong></header>'
                f'<p>{trilha}</p>'
                + (f'<p><strong>Impacto final:</strong> '
                   f'{esc(str(chain["impacto"]))}</p>'
                   if chain.get("impacto") else "")
                + (f'<p><strong>Quebre aqui:</strong> '
                   f'{esc(str(chain["quebra"]))}</p>'
                   if chain.get("quebra") else "")
                + "</article>")
        chains_html = (
            "<h2>⛓️ Cadeias de ataque</h2>" + "".join(chain_cards)
            if chain_cards else "")
        ai_html = f"""
<section class="card"><h2>🤖 Análise da IA embutida</h2>
<p class="refs">Fonte: {esc(str(ai.get('fonte', 'base-local (offline)')))}</p>
<p>{esc(str(ai.get('resumo_executivo', '')))}</p></section>
{chains_html}
<h2>Achados da suíte — ordem de correção</h2>
<div class="filters"><button class="filter active" data-filter="todas">Todas</button>{filters}</div>
{''.join(cards) if cards else '<p>Nenhum achado. 🎉</p>'}"""

    findings_html = ""
    if findings and not ai:
        items = "\n".join(
            f'<li data-severity="{esc(f.severity)}">'
            f'<span style="color:{sev_color.get(f.severity, "#fff")}">'
            f'[{esc(f.severity)}]</span> <strong>{esc(f.title)}</strong> '
            f'(<code>{esc(f.target)}</code>): {esc(f.detail)}'
            + (f'<br><small>Correção: {esc(f.remediation)}</small>'
               if f.remediation else "") + "</li>"
            for f in sort_findings(findings))
        findings_html = f"<h2>Achados da suíte</h2><ul>{items}</ul>"

    recon_html = ""
    if recon:
        prows = "\n".join(
            f"<tr><td>{r.port}</td><td>{esc(r.service or '-')}</td>"
            f"<td>{esc((r.product + ' ' + r.version).strip() or '-')}</td>"
            f"<td>{esc((r.banner or '-')[:90])}</td></tr>"
            for r in recon if r.state == "open")
        recon_html = ("<h2>Reconhecimento</h2><table><tr><th>Porta</th>"
                      "<th>Serviço</th><th>Produto/Versão</th><th>Banner</th>"
                      f"</tr>{prows}</table>")
    surface_html = ""
    if surface and not ai:
        items = "\n".join(
            f'<li><span style="color:{sev_color.get(f.severity, "#fff")}">'
            f'[{esc(f.severity)}]</span> <strong>{esc(f.title)}</strong> '
            f'({esc(f.check)}): {esc(f.detail)}</li>' for f in surface)
        surface_html = f"<h2>Superfície web/nuvem/API</h2><ul>{items}</ul>"
    rows = "\n".join(
        f'<tr><td>{esc(c.endpoint)}</td><td>{esc(c.identity)}</td>'
        f'<td>{c.check.upper()}</td>'
        f'<td style="color:{verdict_color.get(c.verdict, "#fff")}">'
        f'{esc(ICONS.get(c.verdict, c.verdict))}</td>'
        f'<td>{c.status or "-"}</td><td>{esc(c.detail)}</td></tr>'
        for c in cells)
    matrix_html = ""
    if cells:
        matrix_html = f"""<h2>Matriz de autorização</h2>
<table><tr><th>Endpoint</th><th>Identidade</th><th>Verificação</th>
<th>Veredito</th><th>HTTP</th><th>Detalhe</th></tr>
{rows}</table>"""
    return f"""<!DOCTYPE html>
<html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>authz-matrix — {esc(config.base_url)}</title>
<style>
:root{{--bg:#0d1117;--card:#161b22;--border:#30363d;--text:#e6edf3;
--muted:#8b949e;--accent:#58a6ff}}
*{{box-sizing:border-box}}
body{{background:var(--bg);color:var(--text);
font-family:system-ui,-apple-system,'Segoe UI',sans-serif;
margin:0 auto;max-width:1150px;padding:2rem 1rem;line-height:1.55}}
h1{{font-size:1.9rem;margin:.2rem 0}} h2{{margin-top:2.2rem}}
.card{{background:var(--card);border:1px solid var(--border);
border-radius:14px;padding:1.2rem 1.5rem;margin:1rem 0}}
.dashboard{{display:grid;grid-template-columns:190px 1fr 1fr;gap:1rem}}
@media(max-width:820px){{.dashboard{{grid-template-columns:1fr}}}}
.nota{{font-size:4.2rem;font-weight:800;line-height:1;color:{grade_color}}}
.nota-label{{color:var(--muted);text-transform:uppercase;
letter-spacing:.12em;font-size:.75rem}}
.bar-row{{display:flex;align-items:center;gap:.6rem;margin:.35rem 0}}
.bar-label{{width:150px;color:var(--muted);font-size:.85rem;text-align:right}}
.bar-track{{flex:1;background:#21262d;border-radius:6px;height:14px;
overflow:hidden}}
.bar{{height:100%;border-radius:6px;min-width:2px}}
.kpis{{display:flex;gap:1.4rem;flex-wrap:wrap;margin-top:.6rem}}
.kpi b{{font-size:1.3rem;display:block}}
.kpi span{{color:var(--muted);font-size:.8rem}}
table{{border-collapse:collapse;width:100%;font-size:.9rem}}
td,th{{border:1px solid var(--border);padding:.45rem .6rem;text-align:left}}
th{{background:var(--card)}}
code{{background:#21262d;padding:.1rem .35rem;border-radius:5px;
font-size:.85em;word-break:break-all}}
pre{{background:#0d1117;border:1px solid var(--border);border-radius:10px;
padding:.8rem;overflow-x:auto;font-size:.85rem}}
.finding{{background:var(--card);border:1px solid var(--border);
border-left:5px solid var(--accent);border-radius:12px;
padding:1rem 1.2rem;margin:.8rem 0}}
.badge{{color:#0d1117;font-weight:700;font-size:.72rem;
padding:.15rem .55rem;border-radius:999px;text-transform:uppercase}}
.refs{{color:var(--muted);font-size:.85rem}}
.filters{{display:flex;gap:.5rem;flex-wrap:wrap;margin:.8rem 0}}
.filter{{background:#21262d;color:var(--text);border:1px solid var(--border);
border-radius:999px;padding:.35rem .9rem;cursor:pointer;font-size:.85rem}}
.filter.active{{background:var(--accent);color:#0d1117;font-weight:700}}
@media print{{body{{background:#fff;color:#111;max-width:none}}
.card,.finding{{background:#fff;border-color:#ccc}}
.filters{{display:none}} code,pre{{background:#f4f4f4}}
a{{color:#111}}}}
</style></head><body>
<h1>🛡️ authz-matrix</h1>
<p class="refs">Pentest autorizado · <code>{esc(config.base_url)}</code> ·
authz-matrix {__version__}</p>
<div class="dashboard">
<div class="card"><div class="nota-label">Nota</div>
<div class="nota">{grade_value}</div>
<div class="kpis">
<div class="kpi"><b>{counts['vulnerable']}</b><span>células vulneráveis</span></div>
<div class="kpi"><b>{counts['protected']}</b><span>protegidas</span></div>
<div class="kpi"><b>{sum(sev_counts.values())}</b><span>achados</span></div>
</div></div>
<div class="card"><h3>Por severidade</h3>{chart}</div>
<div class="card"><h3>Por módulo</h3>{module_chart or '<p class="refs">—</p>'}</div>
</div>
{ai_html}
{recon_html}
{findings_html}
{surface_html}
{matrix_html}
<p class="refs">Gerado por authz-matrix {__version__}. Evidências redigidas.
Uso apenas em APIs próprias ou com autorização expressa.</p>
<script>
document.querySelectorAll('.filter').forEach(function(btn){{
  btn.addEventListener('click', function(){{
    document.querySelectorAll('.filter').forEach(function(b){{
      b.classList.remove('active');}});
    btn.classList.add('active');
    var f = btn.getAttribute('data-filter');
    document.querySelectorAll('[data-severity]').forEach(function(el){{
      el.style.display = (f === 'todas' ||
        el.getAttribute('data-severity') === f) ? '' : 'none';
    }});
  }});
}});
</script>
</body></html>
"""
