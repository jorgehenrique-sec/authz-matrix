"""Classificação da matriz: BOLA, BFLA e BOPLA por célula.

- BOLA  (Broken Object Level Authorization): identidade que não é dona lê o
  objeto do dono e recebe o conteúdo dele.
- BFLA  (Broken Function Level Authorization): identidade abaixo do papel
  exigido executa função privilegiada (ex.: rota /admin) com sucesso.
- BOPLA (Broken Object Property Level Authorization): resposta expõe
  propriedades sensíveis a quem não deveria vê-las — ou campos que nunca
  deveriam sair numa leitura (hash de senha, segredo), nem para o dono.

Acesso legítimo (dono no próprio objeto, admin acima do papel exigido) é
marcado como "expected", não como achado.
"""

from __future__ import annotations

from typing import Callable, Dict, List, Optional

import re

from .core import (DEFAULT_SENSITIVE_FIELDS, NEVER_RETURN_FIELDS,
                   PROTECTED_STATUSES, SIMILARITY_THRESHOLD, Cell, Config,
                   Endpoint, Identity, Response, find_sensitive_fields,
                   looks_like_enforcement, redact, similarity)


def _matcher_verdict(endpoint, resp):
    """Matchers explícitos (estilo AuthMatrix/ZAP) têm prioridade máxima."""
    body = resp.body or ""
    if endpoint.forbid_regex and re.search(endpoint.forbid_regex, body):
        return "protected", "forbid_regex casou: acesso negado"
    if endpoint.allow_regex and re.search(endpoint.allow_regex, body):
        return "vulnerable", "allow_regex casou: acesso concedido"
    return "", ""

# fetch(endpoint, identity) -> Response  (injetável para testes)
Fetch = Callable[[Endpoint, Identity], Response]


def _baseline_identity(config: Config, endpoint: Endpoint) -> Identity:
    """Quem deveria conseguir acessar: dono do objeto ou maior papel."""
    if endpoint.owner_identity:
        ident = config.identity(endpoint.owner_identity)
        if ident:
            return ident
    return max(config.identities, key=lambda i: config.rank(i.role))


def _cell(endpoint, identity, check, verdict, detail, resp, baseline,
          sim=0.0, evidence=""):
    return Cell(endpoint=endpoint.name, identity=identity.name, check=check,
                verdict=verdict, detail=detail, status=resp.status,
                baseline_status=baseline.status if baseline else None,
                similarity=sim, evidence=evidence)


def _classify_bola(config, endpoint, identity, resp, baseline) -> Cell:
    owner = config.identity(endpoint.owner_identity)
    if identity.name == endpoint.owner_identity:
        return _cell(endpoint, identity, "bola", "expected",
                     "dono acessando o próprio objeto", resp, baseline)
    if owner and config.rank(identity.role) > config.rank(owner.role):
        return _cell(endpoint, identity, "bola", "expected",
                     f"papel {identity.role} acima do dono — acesso "
                     "administrativo presumido legítimo", resp, baseline)
    if resp.error:
        return _cell(endpoint, identity, "bola", "error",
                     f"erro de rede: {resp.error}", resp, baseline)
    if baseline.status != 200:
        return _cell(endpoint, identity, "bola", "inconclusive",
                     f"dono não acessou o próprio objeto (HTTP {baseline.status}); "
                     "revise owner_id e credenciais de teste", resp, baseline)
    verdict, why = _matcher_verdict(endpoint, resp)
    if verdict:
        return _cell(endpoint, identity, "bola", verdict, why, resp, baseline,
                     evidence=redact(resp.body) if verdict == "vulnerable" else "")
    if resp.status in PROTECTED_STATUSES:
        return _cell(endpoint, identity, "bola", "protected",
                     f"identidade sem posse recebeu HTTP {resp.status}",
                     resp, baseline)
    enforcement = looks_like_enforcement(resp)
    if enforcement:
        return _cell(endpoint, identity, "bola", "protected",
                     f"HTTP {resp.status} mas com enforcement: {enforcement}",
                     resp, baseline)
    if resp.status != 200:
        return _cell(endpoint, identity, "bola", "inconclusive",
                     f"resposta inesperada (HTTP {resp.status})", resp, baseline)
    if endpoint.public:
        return _cell(endpoint, identity, "bola", "expected",
                     "endpoint marcado como público na configuração",
                     resp, baseline)
    sim = similarity(baseline.body, resp.body)
    marker = endpoint.owner_marker and \
        endpoint.owner_marker.lower() in (resp.body or "").lower()
    if marker:
        return _cell(endpoint, identity, "bola", "vulnerable",
                     "leu o objeto do dono e o marcador do dono está na resposta",
                     resp, baseline, sim, redact(resp.body))
    if sim >= SIMILARITY_THRESHOLD:
        return _cell(endpoint, identity, "bola", "vulnerable",
                     f"leu o objeto do dono: conteúdo {sim:.0%} idêntico ao do dono",
                     resp, baseline, sim, redact(resp.body))
    return _cell(endpoint, identity, "bola", "protected",
                 f"HTTP 200 com conteúdo distinto ({sim:.0%} de similaridade) — "
                 "provável resposta própria/vazia, confira manualmente",
                 resp, baseline, sim)


def _classify_bfla(config, endpoint, identity, resp, baseline) -> Cell:
    required = endpoint.requires_role or "admin"
    if config.rank(identity.role) >= config.rank(required):
        return _cell(endpoint, identity, "bfla", "expected",
                     f"papel {identity.role} atende ao exigido ({required})",
                     resp, baseline)
    if resp.error:
        return _cell(endpoint, identity, "bfla", "error",
                     f"erro de rede: {resp.error}", resp, baseline)
    verdict, why = _matcher_verdict(endpoint, resp)
    if verdict:
        return _cell(endpoint, identity, "bfla", verdict, why, resp, baseline,
                     evidence=redact(resp.body) if verdict == "vulnerable" else "")
    if resp.status in PROTECTED_STATUSES:
        return _cell(endpoint, identity, "bfla", "protected",
                     f"função {required} negada com HTTP {resp.status}",
                     resp, baseline)
    enforcement = looks_like_enforcement(resp)
    if enforcement:
        return _cell(endpoint, identity, "bfla", "protected",
                     f"HTTP {resp.status} mas com enforcement: {enforcement}",
                     resp, baseline)
    if resp.status != 200:
        return _cell(endpoint, identity, "bfla", "inconclusive",
                     f"resposta inesperada (HTTP {resp.status})", resp, baseline)
    sim = similarity(baseline.body, resp.body) if baseline.status == 200 else 0.0
    return _cell(endpoint, identity, "bfla", "vulnerable",
                 f"papel {identity.role} executou função que exige {required} "
                 f"(HTTP 200{', conteúdo ' + format(sim, '.0%') + ' igual ao privilegiado' if sim else ''})",
                 resp, baseline, sim, redact(resp.body))


def _classify_bopla(config, endpoint, identity, resp, baseline) -> Cell:
    if resp.error:
        return _cell(endpoint, identity, "bopla", "error",
                     f"erro de rede: {resp.error}", resp, baseline)
    if resp.status != 200 or looks_like_enforcement(resp):
        verdict = "protected" if resp.status in PROTECTED_STATUSES \
            or looks_like_enforcement(resp) else "inconclusive"
        return _cell(endpoint, identity, "bopla", verdict,
                     f"sem corpo de dados para inspecionar (HTTP {resp.status})",
                     resp, baseline)
    fields = endpoint.sensitive_fields or DEFAULT_SENSITIVE_FIELDS
    owner = config.identity(endpoint.owner_identity)
    privileged = identity.name == endpoint.owner_identity or (
        owner and config.rank(identity.role) > config.rank(owner.role))
    # Para dono/admin, só campos que nunca deveriam sair contam como achado.
    wanted = sorted(NEVER_RETURN_FIELDS) if privileged else fields
    found = find_sensitive_fields(resp.body, wanted)
    if found:
        who = "nem para o dono/admin" if privileged else \
            f"para identidade {identity.role} sem posse do objeto"
        return _cell(endpoint, identity, "bopla", "vulnerable",
                     f"propriedades sensíveis expostas {who}: "
                     + ", ".join(found) + " (valores omitidos)",
                     resp, baseline, evidence=redact(resp.body))
    return _cell(endpoint, identity, "bopla", "protected",
                 "nenhuma propriedade sensível na resposta", resp, baseline)


_CLASSIFIERS = {"bola": _classify_bola, "bfla": _classify_bfla,
                "bopla": _classify_bopla}


def run_matrix(config: Config, fetch: Fetch) -> List[Cell]:
    """Executa a matriz: 1 requisição por identidade × endpoint, reusada
    por todas as verificações daquele endpoint."""
    cells: List[Cell] = []
    for endpoint in config.endpoints:
        responses: Dict[str, Response] = {
            ident.name: fetch(endpoint, ident) for ident in config.identities
        }
        baseline_ident = _baseline_identity(config, endpoint)
        baseline = responses[baseline_ident.name]
        for check in endpoint.effective_checks():
            for identity in config.identities:
                cells.append(_CLASSIFIERS[check](
                    config, endpoint, identity, responses[identity.name], baseline))
    return cells


def summarize(cells: List[Cell]) -> Dict[str, int]:
    counts = {v: 0 for v in ("vulnerable", "protected", "expected",
                             "inconclusive", "error")}
    for cell in cells:
        counts[cell.verdict] = counts.get(cell.verdict, 0) + 1
    return counts


def confirm_findings(config: Config, cells: List[Cell], fetch: Fetch) -> List[Cell]:
    """Reexecuta uma vez cada célula vulnerável (replay de confirmação).

    Achado que não se repete vira "inconclusive" — corta falso positivo de
    resposta transitória/cache. Retorna a lista completa atualizada.
    """
    endpoints = {ep.name: ep for ep in config.endpoints}
    identities = {i.name: i for i in config.identities}
    cache = {}
    out = []
    for cell in cells:
        if cell.verdict != "vulnerable":
            out.append(cell)
            continue
        ep, ident = endpoints[cell.endpoint], identities[cell.identity]
        key = (cell.endpoint, cell.identity)
        if key not in cache:
            baseline_ident = _baseline_identity(config, ep)
            cache[key] = (fetch(ep, ident), fetch(ep, baseline_ident))
        resp, baseline = cache[key]
        again = _CLASSIFIERS[cell.check](config, ep, ident, resp, baseline)
        if again.verdict == "vulnerable":
            again.detail += " (confirmado em replay)"
            out.append(again)
        else:
            cell.verdict = "inconclusive"
            cell.detail += f" — NÃO confirmado em replay (2ª vez: {again.verdict}); possível falso positivo"
            out.append(cell)
    return out
