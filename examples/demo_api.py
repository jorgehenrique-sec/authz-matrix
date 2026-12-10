#!/usr/bin/env python3
"""API de demonstração LOCAL e propositalmente vulnerável (só para teste).

Sobe em 127.0.0.1 com três contas de teste e um endpoint de cada tipo:
  /api/invoices/{id}    BOLA   — qualquer logado lê fatura alheia
  /api/users/{id}       BOPLA  — expõe cpf e password_hash
  /api/admin/reports    BFLA   — qualquer logado entra na função admin
  /api/documents/{id}   seguro — só o dono (403 para os demais)
  /api/public/status    público
  /api/legacy/{id}      200 com "access denied" (enforcement, não é achado)
  /search?q=            XSS refletido (sem encoding)
  /search-safe?q=       busca segura (encoding correto, sem achado)
  /product?id=          SQLi erro/booleano/tempo simulado
  /render?name=         SSTI (avalia {{a*b}} e afins)
  /download?file=       path traversal/LFI
  /go?next=             open redirect
  /fetch?url=           SSRF (busca destino controlado, devolve marcador)
  /ping?host=           command injection (echo/sleep)
  /redir?to=            CRLF/header injection
  /admin-panel, /backup.zip  conteúdo descoberto por fuzzing
  /hidden               parâmetro oculto ?debug= muda a resposta
  Server: Apache/2.4.49 banner vulnerável p/ matching de CVE

Tokens de teste: token-dono, token-outra, token-admin.
Nunca exponha isto em rede: é material de laboratório.
"""

import html
import json
import re
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# Estado das falhas de lógica plantadas (caçador de falhas novas).
CUPONS_USADOS = {}
ESTOQUE_RESERVADO = set()

USERS = {"Bearer token-dono": ("dono", "user"),
         "Bearer token-outra": ("outra-conta", "user"),
         "Bearer token-admin": ("admin", "admin")}


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.49"
    sys_version = "(Unix)"

    def log_message(self, *args):  # silêncio no terminal
        pass

    def _send(self, status, payload, extra=None):
        if isinstance(payload, str):
            body = payload.encode()
            ctype = "text/html; charset=utf-8"
        elif isinstance(payload, bytes):
            body, ctype = payload, "text/plain; charset=utf-8"
        else:
            body, ctype = json.dumps(payload).encode(), "application/json"
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        # Falhas de superfície proposital: CORS reflete Origin + cookie fraco.
        origin = self.headers.get("Origin")
        if origin:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Credentials", "true")
        self.send_header("Set-Cookie", "sessao=abc123; Path=/")
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        self._send(200, {}, {"Allow": "GET, HEAD, OPTIONS, TRACE, DELETE"})

    def do_GET(self):
        user, role = USERS.get(self.headers.get("Authorization", ""), (None, None))
        path = self.path.split("?")[0]
        if path == "/":
            return self._send(200, {"app": "demo", "status": "ok"})
        if path == "/.env":
            return self._send(200, b"DATABASE_URL=postgres://demo\nSECRET_KEY=demo123\n")
        if path == "/api/public/status":
            return self._send(200, {"status": "ok", "versao": "1.0"})
        # ---- suíte completa: endpoints de injeção/fuzz (laboratório) ----
        query = {k: v[0] for k, v in
                 urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).items()}
        if path == "/search":
            return self._send(200, f"<html><body>Resultados para: "
                                   f"{query.get('q', '')}</body></html>")
        if path == "/search-safe":
            return self._send(200, "<html><body>Resultados para: "
                              f"{html.escape(query.get('q', ''))}</body></html>")
        if path == "/product":
            pid = query.get("id", "")
            if "SLEEP(2)" in pid or "pg_sleep(2)" in pid:
                time.sleep(2)
                return self._send(200, {"id": 1, "nome": "produto demo",
                                        "preco": 10})
            if "AND 1=2" in pid or "'1'='2" in pid:
                return self._send(200, {"produtos": []})
            if "'" in pid and "AND" not in pid:
                return self._send(500, "You have an error in your SQL syntax; "
                                       "check the manual near '' at line 1")
            return self._send(200, {"id": 1, "nome": "produto demo",
                                    "preco": 10, "estoque": 5})
        if path == "/render":
            name = query.get("name", "")
            match = re.search(r"(?:\{\{|\$\{|<%=|#\{)\s*(\d+)\*(\d+)", name)
            if match:
                name = str(int(match.group(1)) * int(match.group(2)))
            return self._send(200, f"<html><body>Ola, {name}</body></html>")
        if path == "/download":
            fname = query.get("file", "")
            if ".." in fname or fname.startswith("/etc/"):
                return self._send(200, b"root:x:0:0:root:/root:/bin/bash\n"
                                       b"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n")
            return self._send(200, b"conteudo do arquivo publico")
        if path == "/go":
            return self._send(302, b"redirecionando",
                              {"Location": query.get("next", "/")})
        if path == "/fetch":
            url = query.get("url", "")
            if "marcador-ssrf" in url:
                return self._send(200, {"buscado": url,
                                        "conteudo": "AMX-SSRF-OK"})
            return self._send(200, {"buscado": url, "conteudo": "generico"})
        if path == "/ping":
            host = query.get("host", "")
            echo = re.search(r"echo\s+(amx[0-9a-f]+)", host)
            if echo:
                return self._send(200, f"PING resultado\n{echo.group(1)}\n")
            if "sleep 2" in host:
                time.sleep(2)
            return self._send(200, "PING resultado: 1 pacote, ok")
        if path == "/redir":
            dest = query.get("to", "/")
            extra = {"Location": "/"}
            if "\r\n" in dest:
                injected = dest.split("\r\n", 1)[1]
                if ":" in injected:
                    name, _, value = injected.partition(":")
                    extra[name.strip()] = value.strip()
            return self._send(302, b"redirecionando", extra)
        if path == "/admin-panel":
            return self._send(200, "<html><body>Painel administrativo "
                                   "demo</body></html>")
        if path == "/backup.zip":
            return self._send(200, b"PK\x03\x04 backup demo")
        if path == "/hidden":
            if "debug" in query:
                return self._send(200, {"status": "ok", "debug": True,
                                        "interno": "detalhes internos demo",
                                        "versao_interna": "9.9.9"})
            return self._send(200, {"status": "ok"})
        query = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
        if path == "/api/loja/preco":
            # Falha plantada: quantidade negativa gera total negativo.
            qtd = float(query.get("quantidade", ["1"])[0])
            return self._send(200, {"quantidade": qtd, "preco_unitario": 50,
                                    "total": 50 * qtd})
        if path == "/api/loja/preco-seguro":
            try:
                qtd = float(query.get("quantidade", ["1"])[0])
            except ValueError:
                return self._send(400, {"error": "quantidade inválida"})
            if qtd <= 0 or qtd > 1000:
                return self._send(400, {"error": "quantidade fora da faixa"})
            return self._send(200, {"quantidade": qtd, "preco_unitario": 50,
                                    "total": 50 * qtd})
        if path == "/api/relatorio":
            # Falha plantada: tipo inesperado derruba com stack trace.
            formato = query.get("formato", ["json"])[0]
            if formato.startswith(("[", "{")):
                return self._send(500, "Traceback (most recent call last):\n"
                                  "  File \"relatorio.py\", line 42\n"
                                  "TypeError: unhashable type: 'list'")
            return self._send(200, {"formato": formato, "linhas": 3})
        if path == "/api/cupom/aplicar":
            # Falha plantada: cupom reutilizável infinitamente.
            codigo = query.get("codigo", [""])[0]
            CUPONS_USADOS[codigo] = CUPONS_USADOS.get(codigo, 0) + 1
            return self._send(200, {"codigo": codigo,
                                    "desconto_aplicado": True,
                                    "vezes": CUPONS_USADOS[codigo]})
        if path == "/api/estoque/reservar":
            # Falha plantada: check-then-act sem atomicidade (race).
            item = query.get("item", [""])[0]
            if item in ESTOQUE_RESERVADO:
                return self._send(409, {"error": "esgotado"})
            time.sleep(0.08)
            ESTOQUE_RESERVADO.add(item)
            return self._send(200, {"item": item, "reservado": True})
        if user is None:
            return self._send(401, {"error": "unauthorized"})
        if path.startswith("/api/pedidos/"):
            # Falha plantada: pedido sequencial sem checagem de dono.
            pedido = path.rsplit("/", 1)[-1]
            return self._send(200, {"id": pedido,
                                    "cliente": f"cliente-{pedido}",
                                    "total": 123.45})
        if path.startswith("/api/pedidos-seguro/"):
            pedido = path.rsplit("/", 1)[-1]
            if pedido != "1001" or user != "dono":
                return self._send(403, {"error": "forbidden"})
            return self._send(200, {"id": pedido, "cliente": "cliente-dono",
                                    "total": 123.45})
        if path.startswith("/api/invoices/"):
            # BOLA: não confere se a fatura pertence a quem pediu.
            return self._send(200, {"id": 1001, "valor": 99.9,
                                    "cliente": "cliente-dono",
                                    "request_id": self.headers.get("X-Req", "abc")})
        if path.startswith("/api/users/"):
            # BOPLA: propriedades sensíveis na resposta.
            return self._send(200, {"id": 1001, "nome": "Cliente Dono",
                                    "cpf": "123.456.789-00",
                                    "password_hash": "$2b$12$hashficticiohashficticio"})
        if path == "/api/admin/reports":
            # BFLA: função admin sem checar papel.
            return self._send(200, {"relatorios": ["financeiro", "usuarios"],
                                    "total_usuarios": 42})
        if path.startswith("/api/documents/"):
            if user == "dono" or role == "admin":
                return self._send(200, {"id": 1001, "titulo": "contrato do dono"})
            return self._send(403, {"error": "forbidden"})
        if path.startswith("/api/legacy/"):
            # Enforcement com HTTP 200: NÃO é vulnerabilidade.
            return self._send(200, {"error": "access denied",
                                    "mensagem": "sem permissão para este recurso"})
        return self._send(404, {"error": "not found"})


def make_server(port=0):
    return ThreadingHTTPServer(("127.0.0.1", port), Handler)


if __name__ == "__main__":
    server = make_server(8765)
    print("demo_api em http://127.0.0.1:8765 (Ctrl+C para parar)")
    server.serve_forever()
