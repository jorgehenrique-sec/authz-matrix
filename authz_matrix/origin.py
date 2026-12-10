"""Descoberta de origem atrás de CDN/WAF + enumeração DNS profissional.

Estratégia clássica de pentest (PTES recon / OWASP WSTG): Cloudflare e
similares só protegem se a origem for inalcançável. Na prática a origem
vaza por:
- subdomínios que não passam pela CDN (mail, ftp, dev, direct, origin…)
- registros MX/SPF/TXT com IP real (ip4:/ip6: no SPF)
- SANs do certificado TLS revelando subdomínios internos
- CNAMEs pendurados (subdomain takeover)

Tudo aqui é consulta DNS pública/passiva sobre o domínio do escopo —
nenhuma conexão é feita ao IP candidato (confirmar a origem é decisão
do operador, dentro da autorização). Resolver injetável p/ teste.
"""

from __future__ import annotations

import ipaddress
import re
import secrets
import socket
import ssl
import struct
from typing import Callable, Dict, List, Optional, Tuple

from .findings import Finding

# Faixas públicas de CDN (documentação pública dos fornecedores).
CDN_RANGES = {
    "Cloudflare": [
        "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22",
        "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
        "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22",
        "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
        "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
        "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32",
        "2405:b500::/32", "2405:8100::/32", "2a06:98c0::/29",
        "2c0f:f248::/32",
    ],
    "Fastly": [
        "23.235.32.0/20", "43.249.72.0/22", "103.244.50.0/24",
        "103.245.222.0/23", "103.245.224.0/24", "104.156.80.0/20",
        "140.248.64.0/18", "140.248.128.0/17", "146.75.0.0/17",
        "146.75.128.0/17", "151.101.0.0/16", "157.52.64.0/18",
        "167.82.0.0/17", "167.82.128.0/17", "172.111.64.0/18",
        "185.31.16.0/22", "199.27.72.0/21",
    ],
    "CloudFront": ["13.32.0.0/15", "13.224.0.0/14", "52.84.0.0/15",
                   "54.182.0.0/16", "54.192.0.0/16", "54.230.0.0/16",
                   "54.239.128.0/18", "99.84.0.0/16", "143.204.0.0/16",
                   "204.246.164.0/22", "205.251.192.0/19"],
    "Sucuri": ["192.124.249.0/24", "185.93.228.0/22", "66.248.200.0/22"],
}
_CDN_NETS = [(vendor, ipaddress.ip_network(cidr))
             for vendor, cidrs in CDN_RANGES.items() for cidr in cidrs]

# Subdomínios que historicamente escapam da CDN (recon profissional).
CANDIDATE_LABELS = [
    "mail", "smtp", "pop", "imap", "ftp", "sftp", "dev", "staging",
    "stage", "test", "direct", "origin", "cpanel", "whm", "webmail",
    "api", "admin", "vpn", "remote", "server", "host", "ns1", "ns2",
    "mx", "autodiscover", "autoconfig", "git", "jenkins", "beta",
    "old", "backup", "internal", "intranet", "portal", "app", "www2",
    "origin-www", "direct-connect", "real", "backend", "db", "mysql",
    "phpmyadmin", "plesk", "exchange", "owa", "citrix", "gateway",
    "files", "storage", "cdn-origin", "static", "assets", "img",
    "upload", "uploads", "demo", "sandbox", "homolog", "hml", "qa",
    "preprod", "prod", "live", "secure", "login", "auth", "sso",
]
MAX_CANDIDATES = 80

# Serviços cujo CNAME pendurado = takeover (fingerprint de corpo).
TAKEOVER_SERVICES = [
    ("github.io", "There isn't a GitHub Pages site here"),
    ("herokuapp.com", "No such app"),
    ("herokudns.com", "No such app"),
    ("s3.amazonaws.com", "NoSuchBucket"),
    ("s3-website", "NoSuchBucket"),
    ("azurewebsites.net", "404 Web Site not found"),
    ("cloudapp.net", "404 Web Site not found"),
    ("trafficmanager.net", "404 Web Site not found"),
    ("shopify.com", "Sorry, this shop is currently unavailable"),
    ("bitbucket.io", "Repository not found"),
    ("ghost.io", "The thing you were looking for is no longer here"),
    ("surge.sh", "project not found"),
    ("pantheonsite.io", "404 error unknown site"),
    ("wpengine.com", "The site you were looking for couldn't be found"),
    ("readthedocs.io", "unknown to Read the Docs"),
    ("gitlab.io", "The page you're looking for could not be found"),
    ("netlify.app", "Not Found - Request ID"),
    ("vercel.app", "The deployment could not be found"),
    ("fastly.net", "Fastly error: unknown domain"),
    ("zendesk.com", "Help Center Closed"),
    ("freshdesk.com", "There is no helpdesk here"),
    ("uservoice.com", "This UserVoice subdomain is currently available"),
    ("tumblr.com", "Whatever you were looking for doesn't live here"),
    ("wordpress.com", "Do you want to register"),
    ("acquia-sites.com", "Web Site Not Found"),
    ("helpscoutdocs.com", "No settings were found for this company"),
    ("cargo.site", "404 Not Found"),
    ("statuspage.io", "You are being redirected"),
    ("unbouncepages.com", "The requested URL was not found"),
    ("webflow.io", "The page you are looking for doesn't exist"),
]


def cdn_vendor(ip: str) -> str:
    """Fornecedor CDN se o IP pertence a faixa pública conhecida."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    for vendor, net in _CDN_NETS:
        if addr.version == net.version and addr in net:
            return vendor
    return ""


# --------------------------------------------------------------------------
# Cliente DNS mínimo (UDP, zero dependências) — A/AAAA/CNAME/MX/TXT/NS
# --------------------------------------------------------------------------

_QTYPES = {"A": 1, "NS": 2, "CNAME": 5, "MX": 15, "TXT": 16, "AAAA": 28}


def _system_resolver() -> str:
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    return parts[1]
    except OSError:
        pass
    return "1.1.1.1"


def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        encoded = label.encode("idna")
        out += bytes([len(encoded)]) + encoded
    return out + b"\x00"


def _decode_name(data: bytes, offset: int) -> Tuple[str, int]:
    labels, jumped, end = [], False, offset
    while offset < len(data):
        length = data[offset]
        if length == 0:
            offset += 1
            break
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack(">H", data[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                end = offset + 2
            jumped, offset = True, pointer
            continue
        offset += 1
        labels.append(data[offset:offset + length].decode("utf-8", "replace"))
        offset += length
    return ".".join(labels), (end if jumped else offset)


def dns_query(name: str, rtype: str, server: str = "",
              timeout: float = 3.0) -> List[str]:
    """Consulta DNS pública; devolve valores como strings. [] em falha."""
    qtype = _QTYPES.get(rtype.upper())
    if not qtype or not name:
        return []
    txid = secrets.randbelow(65536)
    packet = struct.pack(">HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    packet += _encode_name(name) + struct.pack(">HH", qtype, 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        sock.sendto(packet, (server or _system_resolver(), 53))
        data, _ = sock.recvfrom(4096)
    except OSError:
        return []
    finally:
        sock.close()
    if len(data) < 12:
        return []
    _id, _flags, qd, an, _ns, _ar = struct.unpack(">HHHHHH", data[:12])
    offset = 12
    for _ in range(qd):
        _n, offset = _decode_name(data, offset)
        offset += 4
    results = []
    for _ in range(an):
        if offset + 10 > len(data):
            break
        _n, offset = _decode_name(data, offset)
        rtype_got, _cls, _ttl, rdlen = struct.unpack(
            ">HHIH", data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlen]
        if rtype_got == 1 and rdlen == 4:
            results.append(socket.inet_ntoa(rdata))
        elif rtype_got == 28 and rdlen == 16:
            results.append(socket.inet_ntop(socket.AF_INET6, rdata))
        elif rtype_got in (2, 5):
            results.append(_decode_name(data, offset)[0])
        elif rtype_got == 15 and rdlen > 2:
            results.append(_decode_name(data, offset + 2)[0])
        elif rtype_got == 16:
            txt, pos = "", 0
            while pos < len(rdata):
                ln = rdata[pos]
                txt += rdata[pos + 1:pos + 1 + ln].decode("utf-8", "replace")
                pos += 1 + ln
            results.append(txt)
        offset += rdlen
    return results


def parse_spf(txt_records: List[str]) -> Dict[str, List[str]]:
    """Extrai ip4/ip6/include/a/mx de registros SPF."""
    found: Dict[str, List[str]] = {"ips": [], "includes": [], "hosts": []}
    for record in txt_records:
        if "v=spf1" not in record.lower():
            continue
        for mech in record.split():
            mech = mech.lstrip("+-~?")
            low = mech.lower()
            if low.startswith(("ip4:", "ip6:")):
                found["ips"].append(mech.split(":", 1)[1].split("/")[0])
            elif low.startswith("include:"):
                found["includes"].append(mech.split(":", 1)[1])
            elif low.startswith(("a:", "mx:")):
                found["hosts"].append(mech.split(":", 1)[1])
    return found


def cert_sans(host: str, timeout: float = 4.0) -> List[str]:
    """SANs do certificado TLS do host do escopo (consulta pública)."""
    try:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with socket.create_connection((host, 443), timeout=timeout) as raw:
            with ctx.wrap_socket(raw, server_hostname=host) as tls:
                cert = tls.getpeercert() or {}
        return [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
    except (OSError, ssl.SSLError):
        return []


def _registrable(host: str) -> str:
    parts = host.lower().strip(".").split(".")
    if len(parts) >= 3 and parts[-2] in ("com", "net", "org", "gov",
                                         "edu", "mil") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def find_origin(host: str, resolver: Optional[Callable] = None,
                fetch: Optional[Callable] = None,
                labels: Optional[List[str]] = None,
                sans: Optional[List[str]] = None) -> List[Finding]:
    """Enumera DNS do domínio e pontua candidatos a IP de origem.

    resolver(name, rtype) -> [valores]; padrão = dns_query real.
    fetch(url, method, data, headers) opcional p/ confirmar takeover.
    Nenhuma conexão é feita aos IPs candidatos.
    """
    resolve = resolver or (lambda n, t: dns_query(n, t))
    host = (host or "").lower().strip(".")
    if not host or re.fullmatch(r"[\d.]+", host):
        return []
    domain = _registrable(host)
    findings: List[Finding] = []

    main_ips = resolve(host, "A") + resolve(host, "AAAA")
    main_cdn = next((cdn_vendor(ip) for ip in main_ips if cdn_vendor(ip)), "")
    # Wildcard: label aleatório resolve => enumeração não prova existência.
    wildcard_ips = set(resolve(
        f"amx-{secrets.token_hex(6)}.{domain}", "A"))

    candidates: Dict[str, Dict] = {}

    def add_candidate(ip: str, source: str, weight: int, via: str = ""):
        if not ip or cdn_vendor(ip):
            return
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return
        if addr.is_private or addr.is_loopback or addr.is_reserved:
            return
        entry = candidates.setdefault(
            ip, {"score": 0, "sources": [], "via": set()})
        entry["score"] += weight
        if source not in entry["sources"]:
            entry["sources"].append(source)
        if via:
            entry["via"].add(via)

    # 1) MX + SPF/TXT — vazamento clássico de origem.
    for mx_host in resolve(domain, "MX"):
        for ip in resolve(mx_host, "A"):
            add_candidate(ip, f"MX {mx_host}", 30, mx_host)
    spf = parse_spf(resolve(domain, "TXT"))
    for ip in spf["ips"]:
        add_candidate(ip, "SPF ip4/ip6", 40)
    for spf_host in spf["hosts"]:
        for ip in resolve(spf_host, "A"):
            add_candidate(ip, f"SPF {spf_host}", 25, spf_host)

    # 2) Subdomínios candidatos + SANs do certificado.
    names = {f"{label}.{domain}"
             for label in (labels or CANDIDATE_LABELS)[:MAX_CANDIDATES]}
    for san in (sans if sans is not None else cert_sans(host)):
        san = san.lower().lstrip("*.")
        if san.endswith(domain) and san != domain:
            names.add(san)
    discovered, takeover_checks = [], []
    for name in sorted(names):
        cnames = resolve(name, "CNAME")
        ips = resolve(name, "A")
        for cname in cnames:
            takeover_checks.append((name, cname))
            for ip in resolve(cname, "A"):
                if ip not in wildcard_ips:
                    add_candidate(ip, f"CNAME {name}", 20, name)
        real_ips = [ip for ip in ips if ip not in wildcard_ips]
        if real_ips or cnames:
            discovered.append(name)
        label = name.split(".")[0]
        weight = 35 if label in ("direct", "origin", "real", "backend",
                                 "origin-www", "direct-connect") else 20
        for ip in real_ips:
            if ip not in main_ips:
                add_candidate(ip, f"subdomínio {name}", weight, name)

    # 3) Takeover: CNAME p/ serviço conhecido + fingerprint/NXDOMAIN.
    for name, cname in takeover_checks:
        service = next(((suffix, fp) for suffix, fp in TAKEOVER_SERVICES
                        if cname.lower().rstrip(".").endswith(suffix)), None)
        if not service:
            continue
        suffix, fingerprint = service
        confirmed, evidence = False, f"CNAME -> {cname}"
        if fetch is not None:
            resp = fetch(f"http://{name}/", "GET", None, {})
            if fingerprint.lower() in (resp.body or "").lower():
                confirmed = True
                evidence += f"; fingerprint '{fingerprint}' na resposta"
            elif resp.status is None:
                evidence += "; sem resposta HTTP"
            else:
                continue  # serviço responde conteúdo próprio: sem achado
        findings.append(Finding(
            "origin", "subdomain-takeover",
            "alta" if confirmed else "media",
            f"Possível subdomain takeover: {name}",
            name,
            f"{name} aponta via CNAME para {cname} ({suffix}), serviço "
            "que permite reivindicar nomes abandonados. Se o recurso "
            "foi deletado no provedor, terceiro registra e serve "
            "conteúdo no seu subdomínio (phishing, cookie, CORS).",
            evidence=evidence,
            remediation="Remova o CNAME pendurado ou recrie o recurso "
                        "no provedor; audite DNS em busca de apontamentos "
                        "para serviços desativados.",
            confidence="confirmado" if confirmed else "provavel"))

    # 4) Veredito de origem.
    ranked = sorted(candidates.items(), key=lambda kv: -kv[1]["score"])
    if main_cdn and ranked:
        top_ip, top = ranked[0]
        detail = (
            f"{host} está atrás de {main_cdn} ({', '.join(main_ips[:2])}), "
            f"mas {len(ranked)} IP(s) fora das faixas da CDN foram "
            "encontrados em DNS público — candidatos a origem real, "
            "alcançável sem WAF/rate-limit da borda: " +
            "; ".join(f"{ip} (score {e['score']}: "
                      f"{', '.join(e['sources'][:3])})"
                      for ip, e in ranked[:5]) +
            ". Nenhuma conexão foi feita aos candidatos; confirme no "
            "escopo autorizado antes de testar a origem.")
        findings.append(Finding(
            "origin", "origem-exposta", "alta",
            f"IP de origem provável atrás de {main_cdn}: {top_ip}",
            host, detail,
            evidence=f"fontes: {', '.join(top['sources'])}",
            remediation="Firewall da origem aceitando só faixas da CDN "
                        "(ou Authenticated Origin Pulls/mTLS, Cloudflare "
                        "Tunnel); remova IPs reais de SPF/MX/subdomínios "
                        "e troque o IP se ele já vazou em histórico DNS.",
            confidence="provavel"))
    elif main_cdn:
        findings.append(Finding(
            "origin", "origem-oculta", "info",
            f"Origem não localizada atrás de {main_cdn} (DNS público)",
            host,
            "Subdomínios candidatos, MX, SPF e SANs não revelaram IP "
            "fora das faixas da CDN. Histórico DNS (SecurityTrails/"
            "ViewDNS) e cabeçalhos de e-mail podem revelar mais.",
            remediation="Mantenha firewall só-CDN na origem e monitore "
                        "novos subdomínios fora da CDN."))
    if discovered:
        findings.append(Finding(
            "origin", "subdominios", "info",
            f"{len(discovered)} subdomínio(s) descoberto(s) via DNS",
            domain,
            ", ".join(discovered[:30]) +
            ("…" if len(discovered) > 30 else "") +
            (" (wildcard DNS detectado: existência não comprovada)"
             if wildcard_ips else ""),
            remediation="Inventarie e inclua no escopo de monitoramento; "
                        "subdomínio esquecido é porta de entrada."))
    return findings
