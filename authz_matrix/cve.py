"""Base local de CVEs + matching por produto/versão + checks seguros.

Os dados vivem em ``authz_matrix/data/cves.json`` (arquivo de dados, não
código): cada entrada traz CVE, produto normalizado, faixa de versões
afetadas, severidade, título, correção e o tipo de verificação segura.

Verificação é SEMPRE segura: comparamos produto/versão detectados no banner
ou nos headers, ou a presença de uma porta/superfície conhecida. Nunca
disparamos o exploit, nunca mandamos payload destrutivo, nunca instalamos
persistência/backdoor. O achado sai com confiança ``versao`` para deixar
claro que é "versão afetada detectada", não "exploração confirmada" —
backport de distribuição pode já ter corrigido sem mudar o número.

Atualizar a base: edite o JSON (mesmo schema) ou aponte ``--cve-db`` para
um arquivo próprio. ``import_nvd`` converte um feed JSON do NVD (formato
2.0) para o schema interno, para quem quiser gerar uma base maior.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from .findings import Finding

DEFAULT_DB = Path(__file__).parent / "data" / "cves.json"
_SEVERITIES = {"critica", "alta", "media", "baixa", "info"}


def parse_version(version: str) -> Tuple[int, ...]:
    """'2.4.49' -> (2,4,49); '9.7p1' -> (9,7,1); '1.0.1g' -> (1,0,1,7)."""
    parts: List[int] = []
    for chunk in re.split(r"[.\-_+]", str(version).strip()):
        match = re.match(r"(\d+)([a-z]*\d*)", chunk, re.I)
        if not match:
            continue
        parts.append(int(match.group(1)))
        suffix = match.group(2).lower()
        # p1 (OpenSSH) e letras (OpenSSL 1.0.1g) viram componente extra.
        if suffix.startswith("p") and suffix[1:].isdigit():
            parts.append(int(suffix[1:]))
        elif suffix:
            parts.append(ord(suffix[0]) - ord("a") + 1)
    return tuple(parts) or (0,)


def _cmp(a: Tuple[int, ...], b: Tuple[int, ...]) -> int:
    size = max(len(a), len(b))
    a = a + (0,) * (size - len(a))
    b = b + (0,) * (size - len(b))
    return (a > b) - (a < b)


def version_in_range(version: str, spec) -> bool:
    """Spec: '==2.4.49', '<1.20.1', '>=8.5,<9.8' — ou LISTA de specs
    (uma por branch suportada, ex.: PHP 8.1/8.2/8.3 corrigidos em
    versões diferentes): basta cair em qualquer uma."""
    if isinstance(spec, (list, tuple)):
        return any(version_in_range(version, item) for item in spec)
    if not version or not spec:
        return False
    current = parse_version(version)
    for clause in spec.split(","):
        clause = clause.strip()
        match = re.match(r"(==|<=|>=|<|>|!=)?\s*(.+)", clause)
        if not match:
            return False
        op, target = match.group(1) or "==", match.group(2)
        result = _cmp(current, parse_version(target))
        ok = {"==": result == 0, "!=": result != 0, "<": result < 0,
              "<=": result <= 0, ">": result > 0, ">=": result >= 0}[op]
        if not ok:
            return False
    return True


def load_db(path: Optional[str] = None) -> List[dict]:
    db_path = Path(path) if path else DEFAULT_DB
    doc = json.loads(db_path.read_text(encoding="utf-8"))
    entries = doc.get("entries") if isinstance(doc, dict) else doc
    if not isinstance(entries, list) or not entries:
        raise ValueError(f"base de CVEs vazia ou inválida: {db_path}")
    for entry in entries:
        for field_name in ("cve", "product", "title", "severity"):
            if not entry.get(field_name):
                raise ValueError(f"entrada CVE sem campo {field_name}: {entry}")
        if entry["severity"] not in _SEVERITIES:
            raise ValueError(f"severidade inválida em {entry['cve']}")
        if entry.get("check", "versao") not in ("versao", "porta", "manual"):
            raise ValueError(f"check inválido em {entry['cve']} "
                             "(use versao, porta ou manual)")
    return entries


def match_cves(fingerprints: Iterable[Tuple[str, str, str]],
               entries: List[dict],
               open_ports: Optional[Iterable[int]] = None) -> List[Finding]:
    """fingerprints: (produto, versão, onde foi visto). open_ports: portas.

    Só emite achado quando produto+versão caem na faixa afetada, ou quando
    a entrada é do tipo 'porta' e a porta está aberta. Entradas 'manual'
    nunca viram achado automático (exigem confirmação humana) — ficam na
    base como referência consultável.
    """
    ports = set(open_ports or [])
    findings: List[Finding] = []
    seen = set()
    for product, version, where in fingerprints:
        for entry in entries:
            if entry["product"] != product:
                continue
            if entry.get("check", "versao") != "versao":
                continue
            if not version_in_range(version, entry.get("affected", "")):
                continue
            key = (entry["cve"], where)
            if key in seen:
                continue
            seen.add(key)
            kev_note = (" [CISA KEV: exploração ativa conhecida"
                        + (", uso em ransomware"
                           if entry.get("kev_ransomware") else "")
                        + " — priorize a correção]"
                        if entry.get("kev") else "")
            findings.append(Finding(
                "cve", entry["cve"].lower(), entry["severity"],
                f"{entry['cve']} — {entry['title']}{kev_note}", where,
                f"{product} {version} detectado em {where} está na faixa "
                f"afetada ({entry.get('affected', '?')}). Verificação "
                "segura por versão/banner, sem exploração; confirme se a "
                "distribuição já aplicou backport do patch.",
                evidence=f"{product} {version}",
                remediation=entry.get("remediation", "Atualize o componente."),
                confidence="versao"))
    for entry in entries:
        if entry.get("check") == "porta" and entry.get("port") in ports:
            findings.append(Finding(
                "cve", entry["cve"].lower(), entry["severity"],
                f"{entry['cve']} — {entry['title']}",
                f"porta {entry['port']}",
                f"A porta {entry['port']} está aberta, expondo a superfície "
                "associada a esta CVE. Não disparamos o exploit; trate a "
                "exposição e confirme o nível de patch.",
                evidence=f"porta {entry['port']} aberta",
                remediation=entry.get("remediation", ""),
                confidence="provavel"))
    return findings


def fingerprints_from_headers(headers: Dict[str, object],
                              where: str) -> List[Tuple[str, str, str]]:
    from .recon import fingerprint
    text = " ".join(str(headers.get(name, "")) for name in
                    ("server", "x-powered-by", "x-aspnet-version",
                     "x-generator", "via", "x-jenkins", "x-grafana-version",
                     "x-kibana-version", "x-gitlab-meta", "x-drupal-cache",
                     "x-varnish", "x-haproxy-version"))
    # Headers que trazem só a versão: prefixa o produto p/ o fingerprint.
    for header, product in (("x-jenkins", "Jenkins"),
                            ("x-grafana-version", "Grafana"),
                            ("x-kibana-version", "Kibana")):
        value = str(headers.get(header, "")).strip()
        if value and not text.lower().startswith(product.lower()):
            text += f" {product}/{value}"
    return [(product, version, where)
            for product, version in fingerprint(text) if version]


KEV_URL = ("https://www.cisa.gov/sites/default/files/feeds/"
           "known_exploited_vulnerabilities.json")


def apply_kev(entries: List[dict], kev_doc: dict) -> List[dict]:
    """Marca entradas presentes no catálogo CISA KEV (exploração ativa).

    Função pura/offline: recebe o JSON do KEV já baixado. Retorna cópias
    anotadas com kev=True (+ kev_ransomware) — o achado ganha o alerta
    de priorização no relatório.
    """
    kev = {}
    for vuln in (kev_doc or {}).get("vulnerabilities") or []:
        cve_id = str(vuln.get("cveID", "")).upper()
        if cve_id:
            kev[cve_id] = str(
                vuln.get("knownRansomwareCampaignUse", "")).lower() == "known"
    out = []
    for entry in entries:
        entry = dict(entry)
        if str(entry.get("cve", "")).upper() in kev:
            entry["kev"] = True
            entry["kev_ransomware"] = kev[str(entry["cve"]).upper()]
        out.append(entry)
    return out


def import_nvd(feed: dict) -> List[dict]:
    """Converte feed NVD 2.0 (vulnerabilities[].cve) p/ o schema interno.

    Extrai produto/versões do primeiro CPE vulnerável de cada CVE. É um
    conversor de estrutura: revise severidade/faixas antes de usar em
    produção, porque CPE nem sempre reflete a faixa real com precisão.
    """
    entries = []
    for item in feed.get("vulnerabilities") or []:
        cve = (item or {}).get("cve") or {}
        cve_id = cve.get("id", "")
        descriptions = cve.get("descriptions") or []
        title = next((d.get("value", "") for d in descriptions
                      if d.get("lang") == "en"), cve_id)[:160]
        severity = "media"
        metrics = cve.get("metrics") or {}
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                score = metrics[key][0].get("cvssData", {}).get("baseScore", 0)
                severity = ("critica" if score >= 9 else "alta" if score >= 7
                            else "media" if score >= 4 else "baixa")
                break
        for config in cve.get("configurations") or []:
            for node in config.get("nodes") or []:
                for match in node.get("cpeMatch") or []:
                    if not match.get("vulnerable"):
                        continue
                    parts = str(match.get("criteria", "")).split(":")
                    if len(parts) < 6:
                        continue
                    product = parts[4].replace("_", "-")
                    clauses = []
                    if match.get("versionStartIncluding"):
                        clauses.append(">=" + match["versionStartIncluding"])
                    if match.get("versionStartExcluding"):
                        clauses.append(">" + match["versionStartExcluding"])
                    if match.get("versionEndIncluding"):
                        clauses.append("<=" + match["versionEndIncluding"])
                    if match.get("versionEndExcluding"):
                        clauses.append("<" + match["versionEndExcluding"])
                    if not clauses and parts[5] not in ("*", "-", ""):
                        clauses.append("==" + parts[5])
                    if clauses:
                        entries.append({
                            "cve": cve_id, "product": product,
                            "affected": ",".join(clauses),
                            "severity": severity, "title": title,
                            "check": "versao",
                            "remediation": "Atualize para uma versão "
                                           "fora da faixa afetada."})
                        break
                else:
                    continue
                break
            else:
                continue
            break
    return entries
