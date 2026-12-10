"""WebSocket — handshake, origem (CSWSH) e mensagens de prova.

Cliente WebSocket próprio (RFC 6455) em socket puro, zero dependências:
handshake HTTP Upgrade com validação do ``Sec-WebSocket-Accept``,
frames de texto mascarados (como manda a RFC para cliente), leitura
com teto de tamanho/tempo e close limpo.

Checks (OWASP WSTG-CLNT-10; técnica consagrada do Burp/PortSwigger):

- **Sem autenticação**: handshake 101 sem nenhum header de auth —
  se o servidor ainda manda dado, severidade sobe.
- **Origem não validada (CSWSH)**: handshake com ``Origin`` de outro
  site aceito igual ao da própria origem. Como o navegador manda os
  cookies da vítima, site malicioso abre o WS como ela.
- **Sem TLS**: ``ws://`` fora de loopback expõe mensagens em claro.
- **Eco/erro**: mensagem de prova com marcador devolvida como eco
  (info) e erro com stack trace vazado (baixa).

Tetos duros: poucos caminhos, poucos handshakes, mensagem única de
prova, leitura limitada. Sem flood, sem mensagem destrutiva: o
conteúdo de prova é declarado na config ou um ping JSON inerte.
"""

from __future__ import annotations

import base64
import hashlib
import os
import re
import socket
import ssl
import struct
import urllib.parse
from typing import Callable, List, Optional, Tuple

from .core import redact
from .findings import Finding

MAX_PATHS = 6
MAX_FRAME_BYTES = 65536
DEFAULT_PATHS = ("/ws", "/websocket", "/socket",
                 "/socket.io/?EIO=4&transport=websocket")
_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}
_STACK = re.compile(r"Traceback|stack trace|at [\w.$]+\([\w.]+:\d+\)", re.I)


def accept_key(client_key: str) -> str:
    digest = hashlib.sha1((client_key + _GUID).encode()).digest()
    return base64.b64encode(digest).decode()


def encode_frame(payload: bytes, opcode: int = 0x1,
                 mask_key: Optional[bytes] = None) -> bytes:
    """Frame de cliente: sempre mascarado (RFC 6455 §5.3)."""
    mask_key = mask_key or os.urandom(4)
    header = bytearray([0x80 | opcode])
    length = len(payload)
    if length < 126:
        header.append(0x80 | length)
    elif length <= 0xFFFF:
        header.append(0x80 | 126)
        header += struct.pack(">H", length)
    else:
        header.append(0x80 | 127)
        header += struct.pack(">Q", length)
    masked = bytes(b ^ mask_key[i % 4] for i, b in enumerate(payload))
    return bytes(header) + mask_key + masked


def decode_frame(data: bytes) -> Tuple[int, bytes, int]:
    """(opcode, payload, bytes consumidos); (0, b'', 0) se incompleto."""
    if len(data) < 2:
        return 0, b"", 0
    opcode = data[0] & 0x0F
    masked = bool(data[1] & 0x80)
    length = data[1] & 0x7F
    offset = 2
    if length == 126:
        if len(data) < offset + 2:
            return 0, b"", 0
        length = struct.unpack(">H", data[offset:offset + 2])[0]
        offset += 2
    elif length == 127:
        if len(data) < offset + 8:
            return 0, b"", 0
        length = struct.unpack(">Q", data[offset:offset + 8])[0]
        offset += 8
    if length > MAX_FRAME_BYTES:
        length = MAX_FRAME_BYTES
    mask = b""
    if masked:
        if len(data) < offset + 4:
            return 0, b"", 0
        mask = data[offset:offset + 4]
        offset += 4
    if len(data) < offset + length:
        return 0, b"", 0
    payload = data[offset:offset + length]
    if masked:
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    return opcode, payload, offset + length


def _default_connector(host: str, port: int, use_tls: bool,
                       timeout: float):
    sock = socket.create_connection((host, port), timeout=timeout)
    if use_tls:
        context = ssl.create_default_context()
        sock = context.wrap_socket(sock, server_hostname=host)
    sock.settimeout(timeout)
    return sock


class WebSocketScanner:
    def __init__(self, base_url: str, config: Optional[dict] = None,
                 connector: Optional[Callable] = None,
                 timeout: float = 5.0,
                 on_request: Optional[Callable[[], bool]] = None):
        self.base_url = base_url.rstrip("/")
        self.config = config or {}
        self.connector = connector or _default_connector
        self.timeout = min(max(timeout, 1.0), 10.0)
        self.on_request = on_request
        parsed = urllib.parse.urlparse(self.base_url)
        self.scheme = parsed.scheme
        self.host = parsed.hostname or ""
        self.port = parsed.port or (443 if self.scheme == "https" else 80)
        self.use_tls = self.scheme == "https"
        self.origin = f"{self.scheme}://{parsed.netloc}"
        self.skipped: List[str] = []

    def _handshake(self, path: str, origin: str,
                   extra_headers: Optional[dict] = None):
        """Retorna (status, headers, sock|None, resto_bytes)."""
        if self.on_request is not None and not self.on_request():
            return None, {}, None, b""
        key = base64.b64encode(os.urandom(16)).decode()
        lines = [
            f"GET {path} HTTP/1.1",
            f"Host: {self.host}:{self.port}" if self.port not in (80, 443)
            else f"Host: {self.host}",
            "Upgrade: websocket",
            "Connection: Upgrade",
            f"Sec-WebSocket-Key: {key}",
            "Sec-WebSocket-Version: 13",
            f"Origin: {origin}",
            "User-Agent: authz-matrix",
        ]
        for name, value in (extra_headers or {}).items():
            lines.append(f"{name}: {value}")
        request = ("\r\n".join(lines) + "\r\n\r\n").encode()
        sock = self.connector(self.host, self.port, self.use_tls,
                              self.timeout)
        try:
            sock.sendall(request)
            data = b""
            while b"\r\n\r\n" not in data and len(data) < MAX_FRAME_BYTES:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
        except OSError:
            try:
                sock.close()
            except OSError:
                pass
            return None, {}, None, b""
        head, _, rest = data.partition(b"\r\n\r\n")
        status = None
        headers = {}
        for i, line in enumerate(head.decode("latin-1").split("\r\n")):
            if i == 0:
                match = re.search(r"HTTP/\d\.\d\s+(\d{3})", line)
                status = int(match.group(1)) if match else None
            elif ":" in line:
                name, _, value = line.partition(":")
                headers[name.strip().lower()] = value.strip()
        if status != 101 or headers.get("sec-websocket-accept") != \
                accept_key(key):
            try:
                sock.close()
            except OSError:
                pass
            return status, headers, None, b""
        return status, headers, sock, rest

    def _read_frames(self, sock, rest: bytes, want: int = 2) -> List[str]:
        messages: List[str] = []
        buffer = rest
        try:
            while len(messages) < want:
                opcode, payload, consumed = decode_frame(buffer)
                if consumed:
                    buffer = buffer[consumed:]
                    if opcode in (0x1, 0x2):
                        messages.append(payload.decode("utf-8", "replace"))
                    elif opcode == 0x8:
                        break
                    continue
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buffer += chunk
                if len(buffer) > MAX_FRAME_BYTES:
                    break
        except OSError:
            pass
        return messages

    def _close(self, sock) -> None:
        try:
            sock.sendall(encode_frame(b"", opcode=0x8))
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass

    def check_path(self, path: str) -> List[Finding]:
        findings: List[Finding] = []
        status, _headers, sock, rest = self._handshake(path, self.origin)
        if sock is None:
            return findings  # não é WebSocket aqui (ou recusou): sem achado
        # Dado não solicitado logo após o handshake (janela curta).
        unsolicited: List[str] = []
        try:
            if hasattr(sock, "settimeout"):
                sock.settimeout(0.6)
            unsolicited = self._read_frames(sock, rest, want=1)
            if hasattr(sock, "settimeout"):
                sock.settimeout(self.timeout)
        except OSError:
            pass
        probe = str(self.config.get("probe_message")
                    or '{"tipo":"ping","origem":"authz-matrix"}')
        messages: List[str] = []
        try:
            sock.sendall(encode_frame(probe.encode()))
            messages = self._read_frames(sock, b"", want=2)
        except OSError:
            pass
        self._close(sock)

        findings.append(Finding(
            "websocket", "websocket-sem-autenticacao",
            "alta" if unsolicited else "media",
            f"WebSocket aceita conexão sem autenticação em {path}",
            path,
            "Handshake 101 sem nenhum header de autenticação"
            + (" e o servidor já enviou dado sem ser solicitado."
               if unsolicited else
               ". Se o canal carrega dado de usuário, exija auth no "
               "handshake ou na primeira mensagem (WSTG-CLNT-10)."),
            evidence=redact("mensagem inicial: " + unsolicited[0][:120])
            if unsolicited else "HTTP 101 Switching Protocols",
            remediation="Autentique no handshake (cookie de sessão/"
                        "token) e autorize cada canal/assinatura."))
        if not self.use_tls and self.host not in _LOOPBACK:
            findings.append(Finding(
                "websocket", "websocket-sem-tls", "media",
                f"WebSocket sem TLS (ws://) em {path}",
                path,
                "Mensagens em texto claro: interceptáveis e alteráveis "
                "em trânsito.",
                remediation="wss:// com certificado válido e HSTS."))
        for message in messages:
            if _STACK.search(message):
                findings.append(Finding(
                    "websocket", "websocket-erro-vaza-stack", "baixa",
                    f"Erro de WebSocket vaza stack trace em {path}",
                    path,
                    "Mensagem de erro expõe detalhe interno do servidor.",
                    evidence=redact(message[:200]),
                    remediation="Erros genéricos para o cliente; detalhe "
                                "só no log do servidor."))
                break
        else:
            if any("authz-matrix" in m or "ping" in m.lower()
                   for m in messages):
                findings.append(Finding(
                    "websocket", "websocket-eco", "info",
                    f"WebSocket responde à mensagem de prova em {path}",
                    path,
                    "Canal vivo e ecoando/respondendo: confirme que cada "
                    "mensagem passa por autorização no servidor (ID de "
                    "outro usuário, papel, ação) — WS não herda a "
                    "autorização do HTTP automaticamente.",
                    remediation="Valide autorização por mensagem, não só "
                                "na conexão."))
        # CSWSH: origem estrangeira aceita igual à própria?
        foreign = str(self.config.get("foreign_origin")
                      or "https://origem-externa.exemplo")
        status2, _h, sock2, _r = self._handshake(path, foreign)
        if sock2 is not None:
            self._close(sock2)
            findings.append(Finding(
                "websocket", "websocket-origem-nao-validada", "alta",
                f"WebSocket aceita Origin estrangeiro em {path} (CSWSH)",
                path,
                f"Handshake com Origin {foreign} foi aceito igual ao "
                "da própria origem. Site malicioso abre o WS no "
                "navegador da vítima com os cookies dela "
                "(cross-site WebSocket hijacking, WSTG-CLNT-10).",
                remediation="Valide Origin contra allowlist exata no "
                            "handshake e exija token anti-CSRF no "
                            "upgrade quando houver cookie de sessão."))
        return findings

    def run(self) -> List[Finding]:
        paths = list(self.config.get("paths") or DEFAULT_PATHS)
        findings: List[Finding] = []
        for path in paths[:MAX_PATHS]:
            if isinstance(path, str) and path.startswith("/"):
                findings.extend(self.check_path(path))
        if not findings:
            self.skipped.append(
                "websocket: nenhum endpoint WebSocket respondeu nos "
                "caminhos testados")
        return findings
