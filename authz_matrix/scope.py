"""Salvaguardas visíveis: escopo declarado, tetos duros e auditoria.

Modelo de proteção (sem backdoor, sem senha secreta embutida — segredo
em código aberto é extraível e destruiria a confiança na ferramenta):

1. ``--authorized`` obrigatório em toda execução de teste.
2. **Arquivo de escopo** declarado pelo operador (``--scope``): quem
   autoriza, referência da autorização, alvos permitidos, validade,
   módulos permitidos e tetos de taxa/volume. Alvo fora do escopo é
   **recusado** antes de qualquer requisição. O arquivo pode carregar
   um checksum SHA-256 do próprio conteúdo (``checksum``) para detectar
   adulteração acidental — integridade, não segredo.
3. **Tetos duros** no código: taxa máxima, volume máximo, um host por
   execução, sem CIDR, metadados de nuvem nunca são alvo direto.
4. **Modo seguro por padrão**: payloads de prova, somente leitura;
   checks com efeito colateral (race, reuso com escrita) só com
   ``--aggressive`` explícito e dentro do escopo.
5. **Log de auditoria local** (JSONL) de cada execução e de cada
   recusa: quem, quando, alvo, módulos, escopo e resultado. Sem
   credenciais, sem evidência.
6. Aviso legal claro: uso sem autorização é responsabilidade do
   operador e pode ser crime.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path
from typing import List, Optional

LEGAL_NOTICE = (
    "AVISO LEGAL: esta ferramenta faz testes de segurança ativos. Rode "
    "apenas em sistemas próprios ou com autorização expressa e escrita "
    "do proprietário, dentro do escopo combinado. Uso sem autorização "
    "pode violar a legislação aplicável (no Brasil, p.ex. a Lei "
    "nº 12.737/2012 e o Marco Civil da Internet) e é responsabilidade "
    "exclusiva de quem executa.")

# Tetos duros: nenhum arquivo de escopo/config consegue passar daqui.
MAX_RPS_HARD = 20.0          # requisições/segundo (delay mínimo 0.05s)
MAX_REQUESTS_HARD = 5000     # requisições por execução
MAX_CASES_HARD = 2000        # casos do caçador por execução
METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal",
                  "100.100.100.200"}


def scope_checksum(doc: dict) -> str:
    """SHA-256 do conteúdo canônico (sem o próprio campo checksum)."""
    clean = {k: v for k, v in doc.items() if k != "checksum"}
    canonical = json.dumps(clean, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass
class Scope:
    operator: str = ""
    authorization_ref: str = ""     # ex.: "contrato 123/2026", "sistema próprio"
    targets: List[str] = field(default_factory=list)  # host, *.dom, host:porta
    expires: str = ""               # AAAA-MM-DD (vazio = sem validade)
    modules: List[str] = field(default_factory=list)  # vazio = todos
    max_rps: float = 5.0
    max_requests: int = 3000
    aggressive_allowed: bool = False
    checksum: str = ""
    path: str = ""

    def target_allowed(self, host: str, port: Optional[int] = None) -> bool:
        host = (host or "").lower()
        for pattern in self.targets:
            pattern = str(pattern).strip().lower()
            if not pattern:
                continue
            pat_host, _, pat_port = pattern.rpartition(":")
            if pat_port.isdigit() and pat_host:
                if port is not None and int(pat_port) != port:
                    continue
                pattern = pat_host
            if fnmatch.fnmatch(host, pattern):
                return True
        return False

    def check(self, base_url: str, modules, aggressive: bool = False,
              today: Optional[date] = None) -> None:
        """Levanta ValueError se a execução viola o escopo declarado."""
        parsed = urllib.parse.urlparse(base_url)
        host = (parsed.hostname or "").lower()
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if host in METADATA_HOSTS and not self.target_allowed(host, port):
            raise ValueError(
                f"alvo {host} é serviço de metadados de nuvem: nunca é "
                "alvo direto fora de escopo explícito")
        if not self.targets:
            raise ValueError("arquivo de escopo sem alvos permitidos "
                             "(campo targets)")
        if not self.target_allowed(host, port):
            raise ValueError(
                f"alvo {host}:{port} FORA do escopo declarado "
                f"({', '.join(self.targets)}). Execução recusada antes "
                "de qualquer requisição.")
        if self.expires:
            try:
                expiry = date.fromisoformat(self.expires)
            except ValueError:
                raise ValueError(f"expires inválido no escopo: "
                                 f"{self.expires!r} (use AAAA-MM-DD)")
            if (today or date.today()) > expiry:
                raise ValueError(
                    f"autorização do escopo venceu em {self.expires}. "
                    "Renove a autorização e atualize o arquivo.")
        if self.modules:
            outside = set(modules) - set(self.modules)
            if outside:
                raise ValueError(
                    f"módulos fora do escopo declarado: "
                    f"{sorted(outside)} (permitidos: {self.modules})")
        if aggressive and not self.aggressive_allowed:
            raise ValueError(
                "--aggressive não permitido por este escopo "
                "(aggressive_allowed=false). Modo seguro é o padrão.")

    @property
    def effective_max_rps(self) -> float:
        return min(max(self.max_rps, 0.1), MAX_RPS_HARD)

    @property
    def effective_max_requests(self) -> int:
        return min(max(self.max_requests, 1), MAX_REQUESTS_HARD)


def load_scope(path: str) -> Scope:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("arquivo de escopo deve ser um objeto JSON")
    declared = str(doc.get("checksum", ""))
    if declared and declared != scope_checksum(doc):
        raise ValueError(
            "checksum do arquivo de escopo não confere: o arquivo foi "
            "alterado depois de declarado. Revise e redeclare o escopo "
            "(authz-matrix --init-scope) antes de testar.")
    scope = Scope(
        operator=str(doc.get("operator", "")),
        authorization_ref=str(doc.get("authorization_ref", "")),
        targets=[str(t) for t in (doc.get("targets") or [])],
        expires=str(doc.get("expires", "")),
        modules=[str(m).lower() for m in (doc.get("modules") or [])],
        max_rps=float(doc.get("max_rps", 5.0)),
        max_requests=int(doc.get("max_requests", 3000)),
        aggressive_allowed=bool(doc.get("aggressive_allowed", False)),
        checksum=declared or scope_checksum(doc),
        path=str(path))
    if not scope.operator or not scope.authorization_ref:
        raise ValueError(
            "escopo precisa declarar operator e authorization_ref "
            "(quem testa e com base em qual autorização)")
    return scope


def scope_template(target: str = "api.exemplo.com") -> dict:
    doc = {
        "operator": "Seu Nome <voce@exemplo.com>",
        "authorization_ref": "sistema próprio / contrato nº ___",
        "targets": [target],
        "expires": "",
        "modules": [],
        "max_rps": 5,
        "max_requests": 3000,
        "aggressive_allowed": False,
        "_instrucoes": [
            "Liste em targets SOMENTE os hosts autorizados "
            "(host, *.dominio ou host:porta).",
            "modules vazio = todos; expires AAAA-MM-DD limita a validade.",
            "Depois de editar, rode: authz-matrix --sign-scope este-arquivo "
            "para gravar o checksum de integridade.",
        ],
    }
    doc["checksum"] = scope_checksum(doc)
    return doc


def sign_scope(path: str) -> str:
    """Grava o checksum de integridade no arquivo de escopo."""
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    doc["checksum"] = scope_checksum(doc)
    Path(path).write_text(json.dumps(doc, ensure_ascii=False, indent=2)
                          + "\n", encoding="utf-8")
    return doc["checksum"]


def default_audit_path() -> Path:
    env = os.environ.get("AUTHZ_MATRIX_AUDIT_LOG")
    if env:
        return Path(env)
    return Path.home() / ".authz-matrix" / "audit.log"


def audit(event: str, path: Optional[str] = None, **fields) -> Optional[Path]:
    """Acrescenta um evento JSONL ao log de auditoria local.

    Nunca grava credencial nem evidência — só metadados da execução.
    Falha de escrita não derruba o teste, mas é reportada no retorno.
    """
    target = Path(path) if path else default_audit_path()
    record = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
              "event": event, **fields}
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        with target.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, ensure_ascii=False) + "\n")
        return target
    except OSError:
        return None
