"""Reconhecimento de rede estilo nmap, reimplementado do zero.

- Port scan TCP connect (o mesmo princípio do ``nmap -sT``): completa o
  handshake, sem raw socket, sem privilégio, sem SYN stealth.
- Banner grabbing: lê o que o serviço anuncia e, em portas HTTP prováveis,
  manda um HEAD mínimo para colher Server/X-Powered-By.
- Fingerprint de produto/versão a partir do banner (alimenta o módulo CVE).
- Integração opcional: se houver ``nmap`` instalado e o usuário pedir
  (``--use-nmap``), chama o binário com ``-sV`` e parseia o XML — nunca
  baixa nem executa nada além do nmap do sistema, com argumentos fixos.

Limites anti-abuso: um único host explícito por execução (sem varredura de
faixa/CIDR), teto de portas, teto de concorrência e timeout curto. Só roda
atrás do ``--authorized`` da CLI.
"""

from __future__ import annotations

import re
import shutil
import socket
import subprocess
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

MAX_PORTS = 1024
MAX_WORKERS = 50
DEFAULT_PORTS = (
    "21,22,23,25,53,80,110,111,135,139,143,389,443,445,465,587,631,636,"
    "873,993,995,1080,1194,1433,1521,1723,2049,2181,2375,3000,3306,3389,"
    "5432,5601,5672,5900,5985,6379,7001,8000,8009,8080,8081,8443,8888,"
    "9000,9090,9200,9300,10000,11211,15672,27017,50000")

SERVICE_NAMES = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns",
    80: "http", 110: "pop3", 111: "rpcbind", 135: "msrpc",
    139: "netbios-ssn", 143: "imap", 389: "ldap", 443: "https",
    445: "microsoft-ds", 465: "smtps", 587: "submission", 631: "ipp",
    636: "ldaps", 873: "rsync", 993: "imaps", 995: "pop3s",
    1080: "socks", 1194: "openvpn", 1433: "ms-sql", 1521: "oracle",
    1723: "pptp", 2049: "nfs", 2181: "zookeeper", 2375: "docker",
    3000: "http-alt", 3306: "mysql", 3389: "rdp", 5432: "postgresql",
    5601: "kibana", 5672: "amqp", 5900: "vnc", 5985: "winrm",
    6379: "redis", 7001: "weblogic", 8000: "http-alt", 8009: "ajp13",
    8080: "http-proxy", 8081: "http-alt", 8443: "https-alt",
    8888: "http-alt", 9000: "http-alt", 9090: "http-alt",
    9200: "elasticsearch", 9300: "elasticsearch", 10000: "webmin",
    11211: "memcached", 15672: "rabbitmq-mgmt", 27017: "mongodb",
    50000: "jenkins",
}
HTTP_PORTS = {80, 3000, 5601, 7001, 8000, 8080, 8081, 8888, 9000, 9090,
              9200, 10000, 15672, 50000}
# Portas cuja exposição costuma ser risco alto quando abertas para a rede.
RISKY_PORTS = {
    23: ("Telnet", "alta", "protocolo sem criptografia; credenciais em claro"),
    2375: ("Docker API sem TLS", "critica",
           "API do Docker aberta = controle total dos contêineres/host"),
    6379: ("Redis", "alta", "frequentemente sem autenticação"),
    9200: ("Elasticsearch", "alta", "frequentemente sem autenticação"),
    11211: ("Memcached", "media", "sem autenticação e amplificação UDP"),
    27017: ("MongoDB", "alta", "frequentemente sem autenticação"),
    3389: ("RDP", "media", "alvo clássico de força bruta e CVE de RCE"),
    445: ("SMB", "media", "superfície histórica de RCE (EternalBlue etc.)"),
    5900: ("VNC", "media", "autenticação fraca comum"),
    5985: ("WinRM", "media", "administração remota Windows"),
    2049: ("NFS", "media", "exportações podem vazar arquivos"),
    873: ("rsync", "media", "módulos podem vazar arquivos sem senha"),
    2181: ("ZooKeeper", "media", "comandos administrativos sem auth"),
    5672: ("AMQP/RabbitMQ", "media", "credencial padrão comum"),
    3306: ("MySQL", "baixa", "banco exposto à rede"),
    5432: ("PostgreSQL", "baixa", "banco exposto à rede"),
    1433: ("SQL Server", "baixa", "banco exposto à rede"),
    21: ("FTP", "media", "credenciais e dados em claro"),
}

# (produto normalizado, regex com grupo de versão) — ordem importa.
_FINGERPRINTS = [
    ("apache-httpd", re.compile(r"Apache(?: HTTP Server)?[/ ](\d+\.\d+\.\d+)", re.I)),
    ("nginx", re.compile(r"nginx[/ ](\d+\.\d+\.\d+)", re.I)),
    ("openssh", re.compile(r"OpenSSH[_/ ](\d+\.\d+(?:p\d+)?)", re.I)),
    ("vsftpd", re.compile(r"vsftpd (\d+\.\d+\.\d+)", re.I)),
    ("proftpd", re.compile(r"ProFTPD (\d+\.\d+\.\d+)", re.I)),
    ("microsoft-iis", re.compile(r"Microsoft-IIS[/ ](\d+\.\d+)", re.I)),
    ("php", re.compile(r"PHP[/ ](\d+\.\d+\.\d+)", re.I)),
    ("tomcat", re.compile(r"Apache Tomcat[/ ](\d+\.\d+\.\d+)", re.I)),
    ("jetty", re.compile(r"Jetty[/ ](\d+\.\d+\.\d+)", re.I)),
    ("openssl", re.compile(r"OpenSSL[/ ](\d+\.\d+\.\d+[a-z]?)", re.I)),
    ("mysql", re.compile(r"(\d+\.\d+\.\d+)-.*(?:MySQL|MariaDB)", re.I)),
    ("mariadb", re.compile(r"(\d+\.\d+\.\d+)-MariaDB", re.I)),
    ("postgresql", re.compile(r"PostgreSQL (\d+\.\d+)", re.I)),
    ("redis", re.compile(r"redis_version:(\d+\.\d+\.\d+)", re.I)),
    ("exim", re.compile(r"Exim (\d+\.\d+)", re.I)),
    ("postfix", re.compile(r"Postfix", re.I)),
    ("lighttpd", re.compile(r"lighttpd[/ ](\d+\.\d+\.\d+)", re.I)),
    ("node", re.compile(r"Node\.js[/ ]v?(\d+\.\d+\.\d+)", re.I)),
    ("python", re.compile(r"Python[/ ](\d+\.\d+\.\d+)", re.I)),
    ("werkzeug", re.compile(r"Werkzeug[/ ](\d+\.\d+\.\d+)", re.I)),
    ("gunicorn", re.compile(r"gunicorn[/ ](\d+\.\d+\.\d+)", re.I)),
    ("wordpress", re.compile(r"WordPress (\d+\.\d+(?:\.\d+)?)", re.I)),
    ("jenkins", re.compile(r"Jenkins[/ ](\d+\.\d+(?:\.\d+)?)", re.I)),
    ("gitlab", re.compile(r"GitLab[/ ](\d+\.\d+\.\d+)", re.I)),
    ("elasticsearch", re.compile(r'"number"\s*:\s*"(\d+\.\d+\.\d+)"')),
    ("grafana", re.compile(r"Grafana[/ ]v?(\d+\.\d+\.\d+)", re.I)),
    ("kibana", re.compile(r"Kibana[/ ]v?(\d+\.\d+\.\d+)", re.I)),
    ("haproxy", re.compile(r"HAProxy(?: version)?[/ ](\d+\.\d+\.\d+)", re.I)),
    ("squid", re.compile(r"squid[/ ](\d+\.\d+(?:\.\d+)?)", re.I)),
    ("rabbitmq", re.compile(r"RabbitMQ[/ ](\d+\.\d+\.\d+)", re.I)),
    ("mongodb", re.compile(r'"version"\s*:\s*"(\d+\.\d+\.\d+)"[^}]*MongoDB|MongoDB[/ ](\d+\.\d+\.\d+)', re.I)),
    ("drupal", re.compile(r"Drupal (\d+\.\d+(?:\.\d+)?)", re.I)),
    ("joomla", re.compile(r"Joomla!? (\d+\.\d+\.\d+)", re.I)),
    ("solr", re.compile(r"(?:Apache )?Solr[/ ](\d+\.\d+\.\d+)", re.I)),
    ("activemq", re.compile(r"ActiveMQ[/ ](\d+\.\d+\.\d+)", re.I)),
    ("weblogic", re.compile(r"WebLogic(?: Server)?[/ ](\d+\.\d+\.\d+)", re.I)),
    ("wildfly", re.compile(r"WildFly[/ ](\d+\.\d+\.\d+)", re.I)),
    ("varnish", re.compile(r"varnish[/-](\d+\.\d+\.\d+)", re.I)),
    ("openldap", re.compile(r"OpenLDAP[/ ](\d+\.\d+\.\d+)", re.I)),
    ("dovecot", re.compile(r"Dovecot[/ ](\d+\.\d+\.\d+)", re.I)),
    ("memcached", re.compile(r"VERSION (\d+\.\d+\.\d+)", re.I)),
]


@dataclass
class PortResult:
    port: int
    state: str = "closed"          # open | closed | filtered
    service: str = ""
    banner: str = ""
    product: str = ""
    version: str = ""
    fingerprints: List[Tuple[str, str]] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {"port": self.port, "state": self.state,
                "service": self.service, "banner": self.banner[:200],
                "product": self.product, "version": self.version,
                "fingerprints": [list(f) for f in self.fingerprints]}


def parse_ports(spec: str) -> List[int]:
    """'22,80,8000-8010' ou 'top'/'padrao' -> lista ordenada, com teto."""
    spec = (spec or "").strip().lower()
    if spec in ("", "top", "padrao", "padrão", "default"):
        spec = DEFAULT_PORTS
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, _, hi = part.partition("-")
            lo_i, hi_i = int(lo), int(hi)
            if not (1 <= lo_i <= hi_i <= 65535):
                raise ValueError(f"faixa de portas inválida: {part}")
            ports.update(range(lo_i, hi_i + 1))
        else:
            port = int(part)
            if not 1 <= port <= 65535:
                raise ValueError(f"porta inválida: {port}")
            ports.add(port)
        if len(ports) > MAX_PORTS:
            raise ValueError(f"máximo de {MAX_PORTS} portas por execução "
                             "(anti-abuso); reduza a lista")
    if not ports:
        raise ValueError("nenhuma porta informada")
    return sorted(ports)


def fingerprint(banner: str) -> List[Tuple[str, str]]:
    """Produto/versão a partir de banner ou headers. Lista (produto, versão)."""
    found: List[Tuple[str, str]] = []
    for product, pattern in _FINGERPRINTS:
        match = pattern.search(banner or "")
        if match:
            version = next((g for g in match.groups() if g), "")
            if (product, version) not in found:
                found.append((product, version))
    return found


def _grab_banner(sock: socket.socket, host: str, port: int,
                 timeout: float) -> str:
    sock.settimeout(timeout)
    try:
        data = sock.recv(1024)
        if data:
            return data.decode("utf-8", errors="replace").strip()
    except (socket.timeout, OSError):
        pass
    # Serviços que esperam o cliente falar primeiro (HTTP e afins).
    probes = []
    if port in HTTP_PORTS or port in (443, 8443):
        probes.append(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n"
                      "User-Agent: authz-matrix\r\n\r\n".encode())
    probes.append(b"\r\n")
    for probe in probes:
        try:
            sock.sendall(probe)
            data = sock.recv(4096)
            if data:
                return data.decode("utf-8", errors="replace").strip()
        except (socket.timeout, OSError):
            continue
    return ""


def scan_port(host: str, port: int, timeout: float = 1.5,
              grab_banner: bool = True) -> PortResult:
    result = PortResult(port=port, service=SERVICE_NAMES.get(port, ""))
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            result.state = "open"
            if grab_banner:
                result.banner = _grab_banner(sock, host, port, timeout)
    except socket.timeout:
        result.state = "filtered"
    except ConnectionRefusedError:
        result.state = "closed"
    except OSError:
        result.state = "filtered"
    if result.banner:
        result.fingerprints = fingerprint(result.banner)
        if result.fingerprints:
            result.product, result.version = result.fingerprints[0]
        # Primeira linha do banner costuma ser a mais informativa.
        result.banner = " | ".join(
            line.strip() for line in result.banner.splitlines()[:4] if line.strip())
    return result


def scan_host(host: str, ports: List[int], timeout: float = 1.5,
              workers: int = 30) -> List[PortResult]:
    """Varre UM host explícito. Sem CIDR/faixa de IPs (anti-abuso)."""
    host = (host or "").strip()
    if not host or "/" in host or " " in host:
        raise ValueError("informe um único host/IP explícito "
                         "(varredura de faixa/CIDR não é suportada)")
    if len(ports) > MAX_PORTS:
        raise ValueError(f"máximo de {MAX_PORTS} portas por execução")
    workers = max(1, min(workers, MAX_WORKERS))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        results = list(pool.map(
            lambda p: scan_port(host, p, timeout=timeout), ports))
    return sorted(results, key=lambda r: r.port)


def parse_nmap_xml(xml_text: str) -> List[PortResult]:
    """Parseia a saída XML do nmap (-oX -) para o mesmo modelo interno."""
    root = ET.fromstring(xml_text)
    results = []
    for port_el in root.iter("port"):
        state_el = port_el.find("state")
        state = state_el.get("state", "") if state_el is not None else ""
        if state not in ("open", "closed", "filtered"):
            continue
        service_el = port_el.find("service")
        product = version = banner = ""
        service = ""
        if service_el is not None:
            service = service_el.get("name", "")
            product_raw = service_el.get("product", "")
            version = service_el.get("version", "")
            banner = " ".join(x for x in (product_raw, version,
                                          service_el.get("extrainfo", "")) if x)
            prints = fingerprint(banner)
            product = prints[0][0] if prints else product_raw.lower().replace(" ", "-")
        result = PortResult(port=int(port_el.get("portid", "0")), state=state,
                            service=service or SERVICE_NAMES.get(
                                int(port_el.get("portid", "0")), ""),
                            banner=banner, product=product, version=version)
        result.fingerprints = fingerprint(banner)
        results.append(result)
    return sorted(results, key=lambda r: r.port)


def run_nmap(host: str, ports: List[int], timeout: int = 300) -> List[PortResult]:
    """Chama o nmap do sistema (se existir) com argumentos fixos e seguros."""
    binary = shutil.which("nmap")
    if not binary:
        raise ValueError("nmap não encontrado no sistema; use o scanner "
                         "embutido (sem --use-nmap)")
    if not host or "/" in host or host.startswith("-"):
        raise ValueError("host inválido para o nmap")
    port_spec = ",".join(str(p) for p in ports)
    proc = subprocess.run(
        [binary, "-sT", "-sV", "--version-light", "-Pn", "-p", port_spec,
         "-oX", "-", host],
        capture_output=True, text=True, timeout=timeout, check=False)
    if proc.returncode != 0 and not proc.stdout.strip():
        raise ValueError(f"nmap falhou: {proc.stderr.strip()[:300]}")
    return parse_nmap_xml(proc.stdout)


def recon_findings(host: str, results: List[PortResult]):
    """Portas abertas viram achados; exposição arriscada sobe a severidade."""
    from .findings import Finding
    findings = []
    for result in results:
        if result.state != "open":
            continue
        label = result.service or "desconhecido"
        version = f" {result.product} {result.version}".strip()
        risky = RISKY_PORTS.get(result.port)
        if risky:
            name, severity, why = risky
            findings.append(Finding(
                "recon", f"porta-{result.port}", severity,
                f"{name} exposto na porta {result.port}",
                f"{host}:{result.port}",
                f"Porta {result.port}/{label} aberta"
                + (f" ({version})" if version.strip() else "")
                + f": {why}.",
                evidence=result.banner[:200],
                remediation="Restrinja por firewall/VPN ao mínimo necessário; "
                            "serviço administrativo não deve ficar exposto."))
        else:
            findings.append(Finding(
                "recon", f"porta-{result.port}", "info",
                f"Porta {result.port}/{label} aberta",
                f"{host}:{result.port}",
                "Serviço acessível na rede"
                + (f": {version}." if version.strip() else "."),
                evidence=result.banner[:200]))
    return findings
