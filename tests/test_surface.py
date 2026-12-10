import base64
import json
import unittest
from datetime import datetime, timedelta, timezone

from authz_matrix.core import Response
from authz_matrix.surface import (EVIL_ORIGIN, analyze_jwt, check_cloud_target,
                                  check_cookies, check_cors, check_exposure,
                                  check_headers, check_leakage, check_methods,
                                  evaluate_tls, run_surface)


def resp(status=200, body="{}", headers=None):
    return Response(status=status, body=body, headers=headers or {})


def jwt(header, payload):
    def enc(obj):
        return base64.urlsafe_b64encode(
            json.dumps(obj).encode()).decode().rstrip("=")
    return f"{enc(header)}.{enc(payload)}.assinatura"


class HeadersCookiesTest(unittest.TestCase):
    def test_headers_ausentes(self):
        findings = check_headers(resp(), is_https=True)
        titles = " ".join(f.title for f in findings)
        self.assertIn("HSTS", titles)
        self.assertIn("clickjacking", titles)

    def test_headers_completos_sem_achado(self):
        headers = {"strict-transport-security": "max-age=31536000",
                   "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                   "x-content-type-options": "nosniff",
                   "referrer-policy": "no-referrer",
                   "permissions-policy": "camera=()"}
        self.assertEqual(check_headers(resp(headers=headers), True), [])

    def test_http_puro_alta(self):
        findings = check_headers(resp(), is_https=False)
        self.assertTrue(any(f.severity == "alta" for f in findings))

    def test_cookie_sem_flags(self):
        r = resp(headers={"set-cookie-list": ["sessao=abc; Path=/"]})
        findings = check_cookies(r, is_https=True)
        self.assertEqual(len(findings), 1)
        self.assertNotIn("abc", findings[0].evidence)

    def test_cookie_com_flags(self):
        r = resp(headers={"set-cookie-list": [
            "sessao=abc; Path=/; Secure; HttpOnly; SameSite=Lax"]})
        self.assertEqual(check_cookies(r, True), [])


class CorsTest(unittest.TestCase):
    def test_reflete_origin_com_credenciais_alta(self):
        r = resp(headers={"access-control-allow-origin": EVIL_ORIGIN,
                          "access-control-allow-credentials": "true"})
        findings = check_cors(r)
        self.assertEqual(findings[0].severity, "alta")

    def test_cors_restrito_sem_achado(self):
        r = resp(headers={"access-control-allow-origin": "https://app.exemplo.com"})
        self.assertEqual(check_cors(r), [])

    def test_sem_cors_sem_achado(self):
        self.assertEqual(check_cors(resp()), [])


class JwtTest(unittest.TestCase):
    def test_alg_none(self):
        findings = analyze_jwt(jwt({"alg": "none"}, {"sub": "1"}), "dono")
        self.assertTrue(any(f.severity == "alta" for f in findings))

    def test_sem_exp_e_jku(self):
        findings = analyze_jwt(
            jwt({"alg": "RS256", "jku": "https://evil.example/k.json"},
                {"sub": "1"}), "dono")
        titles = " ".join(f.title for f in findings)
        self.assertIn("jku", titles)
        self.assertIn("expiração", titles)

    def test_token_saudavel_sem_achado(self):
        exp = int((datetime.now(timezone.utc) + timedelta(hours=1)).timestamp())
        findings = analyze_jwt(jwt({"alg": "HS256"}, {"sub": "1", "exp": exp}),
                               "dono")
        self.assertEqual(findings, [])

    def test_token_opaco_ignorado(self):
        self.assertEqual(analyze_jwt("token-dono", "dono"), [])


class ExposureTest(unittest.TestCase):
    def fetch(self, table):
        def _fetch(path, headers, method):
            return table.get(path, resp(404, '{"error":"not found"}'))
        return _fetch

    def test_env_exposto(self):
        table = {"/.env": resp(200, "DATABASE_URL=postgres://x\nSECRET=1\n")}
        findings = check_exposure(self.fetch(table))
        self.assertTrue(any("/.env" in f.title for f in findings))
        self.assertNotIn("postgres://x", findings[0].evidence)

    def test_spa_catch_all_nao_e_falso_positivo(self):
        spa = resp(200, "<html><title>App</title>DATABASE_URL=</html>")
        table = {"/authz-matrix-pagina-que-nao-existe-404": spa,
                 "/.env": spa}
        self.assertEqual(check_exposure(self.fetch(table)), [])

    def test_200_sem_assinatura_nao_conta(self):
        table = {"/.env": resp(200, "<html>página inicial</html>")}
        self.assertEqual(check_exposure(self.fetch(table)), [])


class LeakageMethodsCloudTlsTest(unittest.TestCase):
    def test_banner_e_stack(self):
        r = resp(body="Traceback (most recent call last): ...",
                 headers={"server": "Apache/2.4.49"})
        titles = " ".join(f.title for f in check_leakage(r))
        self.assertIn("Banner", titles)
        self.assertIn("Stack trace", titles)

    def test_trace_anunciado(self):
        findings = check_methods(resp(headers={"allow": "GET, TRACE"}))
        self.assertEqual(findings[0].severity, "media")

    def test_alvo_metadados_cloud(self):
        self.assertTrue(check_cloud_target("http://169.254.169.254/latest"))
        self.assertEqual(check_cloud_target("https://api.exemplo.com"), [])

    def test_tls_expirado_e_antigo(self):
        past = datetime.now(timezone.utc) - timedelta(days=5)
        findings = evaluate_tls(past, "TLSv1.0")
        self.assertEqual(len(findings), 2)
        future = datetime.now(timezone.utc) + timedelta(days=90)
        self.assertEqual(evaluate_tls(future, "TLSv1.3"), [])


class RunSurfaceTest(unittest.TestCase):
    def test_orquestra_e_ordena_por_severidade(self):
        def fetch_raw(path, headers, method):
            if path == "/.env":
                return resp(200, "SECRET_KEY=abc\n")
            if headers.get("Origin"):
                return resp(headers={
                    "access-control-allow-origin": EVIL_ORIGIN,
                    "access-control-allow-credentials": "true"})
            return resp(404, '{"error":"not found"}')
        findings = run_surface("http://127.0.0.1:8765", fetch_raw,
                               include_tls=False)
        self.assertTrue(findings)
        self.assertEqual(findings[0].severity, "alta")
        checks = {f.check for f in findings}
        self.assertIn("exposicao", checks)
        self.assertIn("cors", checks)


if __name__ == "__main__":
    unittest.main()
