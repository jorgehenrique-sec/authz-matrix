"""Testes v2.4: crawl/JS, templates, WAF/backoff e cache poisoning."""

import importlib.util
import json
import tempfile
import threading
import unittest
from pathlib import Path

from authz_matrix.ai import explain
from authz_matrix.cli import fetch, main
from authz_matrix.core import Response
from authz_matrix.discovery import (crawl, extract_js_endpoints,
                                    find_js_secrets)
from authz_matrix.edge import (BackoffPolicy, check_cache_poisoning,
                               detect_waf, fingerprint_waf)
from authz_matrix.templates import (load_templates, run_templates,
                                    validate_template)

ROOT = Path(__file__).resolve().parent.parent


def _demo_server():
    spec = importlib.util.spec_from_file_location(
        "demo_api", ROOT / "examples" / "demo_api.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    server = module.make_server(0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def _fetch(url, method="GET", data=None, headers=None, **kwargs):
    return fetch(url, method, headers or {}, 5.0, data=data,
                 follow_redirects=False)


class DemoDiscoveryTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _demo_server()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_crawl_finds_pages_js_and_feeds_targets(self):
        result = crawl(self.base, _fetch, seeds=["/"])
        self.assertIn("/pagina", result.pages)
        self.assertIn("/static/app.js", result.js_files)
        self.assertIn("/api/loja/preco?quantidade=2", result.endpoints)
        self.assertTrue(result.websockets)
        # logout nunca é clicado pelo crawler
        self.assertNotIn("/logout", result.pages)
        checks = {f.check for f in result.findings}
        self.assertIn("segredo-em-js", checks)
        self.assertIn("source-map-publico", checks)
        targets = {t["path"] for t in result.param_targets()}
        self.assertIn("/search", targets)
        # valor do segredo nunca aparece no achado
        for finding in result.findings:
            self.assertNotIn("AKIA" + "Z" * 16, finding.evidence + finding.detail)

    def test_templates_match_content_not_just_status(self):
        findings = run_templates(self.base, _fetch)
        checks = {f.check for f in findings}
        self.assertTrue({"git-config-exposto", "actuator-env",
                         "phpinfo-exposto", "env-exposto"} <= checks)
        # swagger/telescope não existem na demo: sem falso positivo
        self.assertNotIn("swagger-ui-publico", checks)
        self.assertNotIn("laravel-telescope", checks)

    def test_waf_and_cache_poisoning(self):
        waf = detect_waf(self.base, _fetch)
        self.assertEqual([f.check for f in waf], ["waf-detectado"])
        self.assertIn("Cloudflare", waf[0].title)
        poison = check_cache_poisoning(self.base, _fetch, "/cache-demo")
        self.assertEqual([(f.check, f.severity) for f in poison],
                         [("cache-poisoning", "alta")])
        self.assertEqual(
            check_cache_poisoning(self.base, _fetch, "/cache-safe"), [])

    def test_cli_new_modules(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "r.json"
            code = main(["--target", self.base + "/cache-demo",
                         "--modules", "crawl,templates,edge",
                         "--authorized", "--yes", "--delay", "0.05",
                         "--no-audit-log", "--json", str(out),
                         "-o", str(Path(tmp) / "r.md")])
            self.assertEqual(code, 1)
            doc = json.loads(out.read_text())
            checks = {f["check"] for f in doc["findings"]}
            self.assertTrue({"segredo-em-js", "git-config-exposto",
                             "waf-detectado", "cache-poisoning"} <= checks)


class DiscoveryUnitTest(unittest.TestCase):
    def test_js_extraction_and_secrets(self):
        source = ("fetch(`/api/itens/${id}`); axios.post('/api/login');"
                  "const x='/admin/painel';")
        endpoints = extract_js_endpoints(source)
        self.assertIn("/api/itens", endpoints)
        self.assertIn("/api/login", endpoints)
        self.assertEqual(find_js_secrets("const a='sem segredo'"), [])
        self.assertTrue(find_js_secrets("k='AKIA" + "Z" * 16 + "'"))

    def test_crawl_never_leaves_origin(self):
        pages = {
            "http://alvo/": Response(200, "<a href='https://fora.example/x'>"
                                          "x</a><a href='/dentro'>d</a>",
                                     headers={"content-type": "text/html"}),
            "http://alvo/dentro": Response(200, "ok"),
            "http://alvo/robots.txt": Response(404, ""),
            "http://alvo/sitemap.xml": Response(404, ""),
        }
        visited = []

        def fake(url, method="GET", data=None, headers=None):
            visited.append(url)
            return pages.get(url, Response(404, ""))

        result = crawl("http://alvo", fake, seeds=["/"])
        self.assertTrue(all(u.startswith("http://alvo/") for u in visited))
        self.assertIn("/dentro", result.pages)


class TemplateUnitTest(unittest.TestCase):
    def test_builtin_templates_valid_and_counted(self):
        templates = load_templates()
        self.assertGreaterEqual(len(templates), 10)

    def test_rejects_write_method_and_credential_header(self):
        with self.assertRaises(ValueError):
            validate_template({"id": "x-teste", "request": {
                "method": "POST", "path": "/x"},
                "matchers": {"status": [200]}})
        with self.assertRaises(ValueError):
            validate_template({"id": "x-teste", "request": {
                "path": "/x", "headers": {"Authorization": "Bearer x"}},
                "matchers": {"status": [200]}})
        with self.assertRaises(ValueError):
            validate_template({"id": "x-teste", "request": {
                "path": "https://fora.example/x"},
                "matchers": {"status": [200]}})

    def test_custom_template_file_and_tag_filter(self):
        doc = {"templates": [{
            "id": "meu-check", "name": "Meu check", "severity": "alta",
            "tags": ["custom"], "request": {"path": "/alvo"},
            "matchers": {"status": [200], "body_contains": ["segredo"]}}]}
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "t.json"
            path.write_text(json.dumps(doc))
            templates = load_templates(str(path))
        fake = lambda url, method="GET", data=None, headers=None: Response(  # noqa: E731
            200, "tem segredo aqui")
        self.assertEqual(len(run_templates(
            "http://alvo", fake, templates=templates, tags=["custom"])), 1)
        self.assertEqual(run_templates(
            "http://alvo", fake, templates=templates, tags=["outra"]), [])


class EdgeUnitTest(unittest.TestCase):
    def test_fingerprint_and_no_waf_no_finding(self):
        vendor, conf = fingerprint_waf(Response(
            403, "cloudflare", headers={"cf-ray": "abc"}))
        self.assertEqual(vendor, "Cloudflare")
        self.assertGreater(conf, 0)
        fake = lambda url, method="GET", data=None, headers=None: Response(200, "ok")  # noqa: E731
        self.assertEqual(detect_waf("http://alvo", fake), [])

    def test_backoff_slows_and_recovers(self):
        clock = [100.0]
        policy = BackoffPolicy(0.2, clock=lambda: clock[0])
        policy.register(Response(429, "", headers={"retry-after": "3"}))
        self.assertGreaterEqual(policy.wait_seconds(), 3)
        self.assertGreater(policy.delay, 0.2)
        clock[0] += 10
        for _ in range(10):
            policy.register(Response(200, "ok"))
        self.assertEqual(policy.factor, 1.0)
        self.assertEqual(policy.delay, 0.2)

    def test_cache_reflection_without_cache_is_not_finding(self):
        def fake(url, method="GET", data=None, headers=None):
            host = (headers or {}).get("X-Forwarded-Host", "demo.local")
            return Response(200, f"host={host}",
                            headers={"cache-control": "private, no-store"})
        self.assertEqual(check_cache_poisoning("http://alvo", fake), [])

    def test_ai_knows_new_checks(self):
        for check in ("segredo-em-js", "source-map-publico",
                      "cache-poisoning", "waf-detectado",
                      "git-config-exposto", "actuator-env", "env-exposto"):
            self.assertNotEqual(explain(check)["titulo"],
                                "Achado de segurança", check)


if __name__ == "__main__":
    unittest.main()
