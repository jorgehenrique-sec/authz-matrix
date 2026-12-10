"""authn + xss (armazenado/DOM) + websocket + cadeias de ataque (v2.6)."""
import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))

from authz_matrix.ai import attack_chains, build_ai_report, explain
from authz_matrix.authn import (AuthnScanner, estimate_entropy_bits,
                                parse_cookies)
from authz_matrix.cli import fetch, main
from authz_matrix.core import Response
from authz_matrix.findings import Finding
from authz_matrix.websocket import (WebSocketScanner, accept_key,
                                    decode_frame, encode_frame)
from authz_matrix.xss import XssScanner, analyze_dom
from demo_api import make_server


def resp(status=200, body="", cookies=None, elapsed=0.0):
    headers = {"set-cookie-list": cookies} if cookies else {}
    return Response(status=status, body=body, headers=headers,
                    elapsed=elapsed)


class AuthnUnitTests(unittest.TestCase):
    def test_cookie_fraco_e_entropia(self):
        scanner = AuthnScanner("https://exemplo.com",
                               lambda *a, **k: resp())
        findings = scanner.check_session_cookie(
            "/login", resp(cookies=["sessao=abc123; Path=/"]))
        checks = {f.check for f in findings}
        self.assertIn("sessao-cookie-fraco", checks)
        self.assertIn("sessao-baixa-entropia", checks)
        forte = scanner.check_session_cookie("/login", resp(cookies=[
            "sessao=" + "a1b2c3d4" * 8 +
            "; Path=/; HttpOnly; Secure; SameSite=Lax"]))
        self.assertEqual(forte, [])
        self.assertGreater(estimate_entropy_bits("a" * 32), 0)
        self.assertLess(estimate_entropy_bits("1234"), 64)

    def test_parse_cookies(self):
        cookies = parse_cookies(resp(cookies=[
            "sessao=xyz; Path=/; HttpOnly", "tema=claro; Path=/"]))
        self.assertEqual(cookies[0]["name"], "sessao")
        self.assertIn("httponly", cookies[0]["attrs"])

    def test_sessao_sequencial(self):
        values = iter(["1001", "1002", "1003", "1004", "1005"])

        def fake(url, method="GET", data=None, headers=None, **kw):
            return resp(cookies=[f"sessao={next(values)}; Path=/; "
                                 "HttpOnly; SameSite=Lax"])
        scanner = AuthnScanner("https://exemplo.com", fake)
        findings = scanner.check_entropy_samples("/login")
        self.assertEqual([f.check for f in findings],
                         ["sessao-sequencial"])

    def test_enumeracao_diferencial_sem_brute_force(self):
        calls = []

        def fake(url, method="GET", data=None, headers=None, **kw):
            calls.append(data)
            if data["usuario"] == "dono":
                return resp(401, '{"erro":"senha incorreta"}', elapsed=0.9)
            return resp(401, '{"erro":"usuario nao encontrado"}',
                        elapsed=0.05)
        scanner = AuthnScanner("https://exemplo.com", fake,
                               env={"U": "dono"})
        findings = scanner._differential(
            {"path": "/login", "user_field": "usuario",
             "pass_field": "senha", "valid_user_env": "U"}, "login")
        self.assertEqual(len(calls), 2)  # 2 tentativas, nunca lista
        self.assertEqual(findings[0].check, "enumeracao-usuario")

    def test_enumeracao_generica_sem_achado(self):
        def fake(url, method="GET", data=None, headers=None, **kw):
            return resp(401, '{"erro":"credenciais invalidas"}',
                        elapsed=0.3)
        scanner = AuthnScanner("https://exemplo.com", fake,
                               env={"U": "dono"})
        findings = scanner._differential(
            {"path": "/login", "valid_user_env": "U"}, "login")
        self.assertEqual(findings, [])

    def test_fixacao_preset_ecoado_sem_credencial(self):
        def fake(url, method="GET", data=None, headers=None, **kw):
            preset = headers["Cookie"].split("=", 1)[1]
            return resp(cookies=[f"sessao={preset}; Path=/"])
        scanner = AuthnScanner("https://exemplo.com", fake,
                               config={"session_cookie": "sessao"})
        findings = scanner.check_fixation({"path": "/login"})
        self.assertEqual(findings[0].check, "sessao-fixacao")
        self.assertEqual(findings[0].confidence, "provavel")

    def test_login_sem_https_fora_de_loopback(self):
        scanner = AuthnScanner("http://exemplo.com",
                               lambda *a, **k: resp())
        findings = scanner.check_login_page(
            "/login", resp(body="<input type='password' name='senha'>"))
        self.assertIn("login-sem-https", {f.check for f in findings})
        local = AuthnScanner("http://127.0.0.1:8765",
                             lambda *a, **k: resp())
        findings = local.check_login_page(
            "/login", resp(body="<input type='password' name='senha'>"))
        self.assertNotIn("login-sem-https", {f.check for f in findings})


class XssUnitTests(unittest.TestCase):
    def test_dom_fluxo_direto(self):
        code = "el.innerHTML = location.hash.slice(1);"
        findings = analyze_dom(code, "/dom")
        self.assertEqual(findings[0].check, "xss-dom")
        self.assertEqual(findings[0].severity, "alta")

    def test_dom_via_variavel(self):
        code = ("const q = new URLSearchParams(location.search).get('q');"
                "el.innerHTML = q;")
        findings = analyze_dom(code, "/dom")
        self.assertEqual(findings[0].severity, "alta")

    def test_dom_seguro_sem_achado(self):
        code = ("el.textContent = location.hash.slice(1);"
                "window.addEventListener('message', function(e){"
                "if (e.origin !== location.origin) return;"
                "el.textContent = e.data;});")
        self.assertEqual(analyze_dom(code, "/dom-seguro"), [])

    def test_postmessage_sem_origem(self):
        code = ("window.addEventListener('message', function(e){"
                "el.innerHTML = e.data;});")
        checks = {f.check for f in analyze_dom(code, "/dom")}
        self.assertIn("postmessage-sem-origem", checks)

    def test_armazenado_codificado_sem_achado(self):
        stored = {}

        def fake(url, method="GET", data=None, headers=None, **kw):
            if method == "POST":
                stored["v"] = data["texto"].replace("<", "&lt;") \
                    .replace(">", "&gt;")
                return resp(201, "{}")
            return resp(200, f"<div>{stored.get('v', '')}</div>")
        scanner = XssScanner("http://127.0.0.1", fake)
        findings = scanner.check_stored(
            {"path": "/comentarios", "field": "texto",
             "read_path": "/comentarios"})
        self.assertEqual(findings, [])

    def test_armazenado_exige_declaracao(self):
        scanner = XssScanner("http://127.0.0.1",
                             lambda *a, **k: resp(), config={})
        self.assertEqual(scanner.run(dom_paths=[]), [])


class WebSocketUnitTests(unittest.TestCase):
    def test_accept_key_rfc6455(self):
        self.assertEqual(accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
                         "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")

    def test_frame_roundtrip_mascarado(self):
        frame = encode_frame(b'{"tipo":"ping"}', mask_key=b"\x01\x02\x03\x04")
        opcode, payload, consumed = decode_frame(frame)
        self.assertEqual(opcode, 0x1)
        self.assertEqual(payload, b'{"tipo":"ping"}')
        self.assertEqual(consumed, len(frame))

    def test_frame_incompleto(self):
        self.assertEqual(decode_frame(b"\x81"), (0, b"", 0))


class ChainTests(unittest.TestCase):
    def test_config_mantem_secoes_novas(self):
        from authz_matrix.core import validate_config
        config = validate_config({
            "base_url": "http://127.0.0.1:8765",
            "identities": [{"name": "dono", "role": "user"},
                           {"name": "anonimo", "role": "anonymous"}],
            "endpoints": [{"name": "recurso",
                           "url_template": "/api/itens/{id}",
                           "owner_id": "1", "owner_identity": "dono"}],
            "authn": {"login": {"path": "/login"}},
            "xss": {"dom_paths": ["/dom"]},
            "websocket": {"paths": ["/ws"]},
        })
        self.assertIn("authn", config.suite)
        self.assertIn("xss", config.suite)
        self.assertIn("websocket", config.suite)

    def _finding(self, check, severity="alta", score=20):
        return {"check": check, "severity": severity, "score": score,
                "title": check, "target": "/alvo", "module": "teste"}

    def test_cadeia_roubo_sessao(self):
        chains = attack_chains([
            self._finding("xss-armazenado"),
            self._finding("sessao-cookie-fraco", "media", 8)])
        chain = next(c for c in chains if c["id"] == "roubo-sessao-xss")
        # severidade combinada: um degrau acima do pior passo
        self.assertEqual(chain["severidade"], "critica")
        self.assertEqual(len(chain["passos"]), 2)
        self.assertIn("xss-armazenado", chain["justificativa"])
        self.assertTrue(chain["quebra"])

    def test_sem_elo_sem_cadeia(self):
        chains = attack_chains([self._finding("xss-armazenado")])
        self.assertEqual(chains, [])

    def test_ia_report_traz_cadeias(self):
        findings = [
            Finding("xss", "xss-armazenado", "alta", "XSS armazenado",
                    "/comentarios", "detalhe"),
            Finding("authn", "sessao-cookie-fraco", "alta",
                    "Cookie fraco", "/login", "detalhe"),
        ]
        report = build_ai_report("F", findings=findings,
                                 base_url="http://127.0.0.1")
        self.assertTrue(report["cadeias_de_ataque"])
        self.assertIn("Cadeia de ataque", report["resumo_executivo"])

    def test_explicacao_especifica_vence_generica(self):
        self.assertIn("armazenado",
                      explain("xss-armazenado")["titulo"].lower())
        self.assertIn("fixation",
                      explain("sessao-fixacao")["titulo"].lower())


class DemoIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = make_server(0)
        cls.port = cls.server.server_address[1]
        cls.base = f"http://127.0.0.1:{cls.port}"
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def _fetch(self, url, method="GET", data=None, headers=None, **kw):
        return fetch(url, method, headers or {}, 5, data=data,
                     follow_redirects=False)

    def test_authn_contra_demo_e_controle_seguro(self):
        env = {"AUTHN_USER": "dono", "AUTHN_PASS": "demo123"}
        scanner = AuthnScanner(self.base, self._fetch, env=env, config={
            "session_cookie": "sessao",
            "login": {"path": "/login", "page_path": "/login",
                      "user_field": "usuario", "pass_field": "senha",
                      "valid_user_env": "AUTHN_USER",
                      "user_env": "AUTHN_USER",
                      "pass_env": "AUTHN_PASS",
                      "success_marker": "bem-vindo"},
            "reset": {"path": "/reset", "user_field": "usuario",
                      "valid_user_env": "AUTHN_USER"},
            "sensitive_paths": ["/conta/transferir"]})
        checks = {f.check for f in scanner.run()}
        for expected in ("sessao-cookie-fraco", "sessao-baixa-entropia",
                         "enumeracao-usuario", "sessao-fixacao",
                         "mfa-ausente-fluxo-sensivel"):
            self.assertIn(expected, checks)
        seguro = AuthnScanner(self.base, self._fetch, env=env, config={
            "session_cookie": "sessao",
            "login": {"path": "/login-seguro",
                      "page_path": "/login-seguro",
                      "user_field": "usuario", "pass_field": "senha",
                      "valid_user_env": "AUTHN_USER",
                      "user_env": "AUTHN_USER",
                      "pass_env": "AUTHN_PASS",
                      "success_marker": "bem-vindo"},
            "reset": {"path": "/reset-seguro", "user_field": "usuario",
                      "valid_user_env": "AUTHN_USER"},
            "sensitive_paths": ["/conta/transferir-seguro"]})
        checks_seguro = {f.check for f in seguro.run()}
        for absent in ("sessao-cookie-fraco", "enumeracao-usuario",
                       "sessao-fixacao", "mfa-ausente-fluxo-sensivel"):
            self.assertNotIn(absent, checks_seguro)

    def test_xss_contra_demo_e_controle_seguro(self):
        scanner = XssScanner(self.base, self._fetch, config={
            "stored": [{"path": "/comentarios", "field": "texto",
                        "read_path": "/comentarios"}],
            "dom_paths": ["/dom"]})
        checks = {f.check for f in scanner.run()}
        self.assertIn("xss-armazenado", checks)
        self.assertIn("xss-dom", checks)
        self.assertIn("postmessage-sem-origem", checks)
        seguro = XssScanner(self.base, self._fetch, config={
            "stored": [{"path": "/comentarios-seguro", "field": "texto",
                        "read_path": "/comentarios-seguro"}],
            "dom_paths": ["/dom-seguro"]})
        self.assertEqual(seguro.run(), [])

    def test_websocket_contra_demo_e_controle_seguro(self):
        scanner = WebSocketScanner(
            self.base, config={"paths": ["/ws", "/ws-seguro", "/nada"]})
        findings = scanner.run()
        checks = {f.check for f in findings}
        self.assertIn("websocket-sem-autenticacao", checks)
        self.assertIn("websocket-origem-nao-validada", checks)
        self.assertTrue(all(f.target == "/ws" for f in findings))

    def test_cli_modulos_novos_com_cadeias(self):
        with tempfile.TemporaryDirectory() as tmp:
            json_out = str(Path(tmp) / "r.json")
            md_out = str(Path(tmp) / "r.md")
            code = main(["--target", self.base + "/dom",
                         "--authorized", "--yes",
                         "--modules", "authn,xss,websocket",
                         "--delay", "0.05",
                         "--json", json_out, "-o", md_out])
            self.assertEqual(code, 1)
            doc = json.loads(Path(json_out).read_text(encoding="utf-8"))
            checks = {f["check"] for f in doc["findings"]}
            self.assertIn("xss-dom", checks)
            self.assertIn("websocket-origem-nao-validada", checks)
            self.assertIn("sessao-cookie-fraco", checks)
            self.assertTrue(doc["ai"]["cadeias_de_ataque"])
            md = Path(md_out).read_text(encoding="utf-8")
            self.assertIn("Cadeias de ataque", md)
            self.assertIn("Autenticação e sessão", md)
            self.assertIn("WebSocket", md)


if __name__ == "__main__":
    unittest.main()
