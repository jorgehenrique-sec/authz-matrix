"""Testes v2.3: módulo advanced, SARIF, completions, KEV, paralelismo."""

import base64
import hashlib
import hmac
import importlib.util
import json
import threading
import time
import unittest
from pathlib import Path

from authz_matrix.advanced import (AdvancedScanner, analyze_jwt_advanced,
                                   crack_jwt_secret, detect_serialized)
from authz_matrix.cli import build_parser, fetch, main
from authz_matrix.completions import completion_script
from authz_matrix.core import Config, Identity, Response
from authz_matrix.cve import apply_kev, load_db, match_cves, version_in_range
from authz_matrix.findings import Finding
from authz_matrix.fuzz import discover_content, fuzz_parameters
from authz_matrix.recon import fingerprint
from authz_matrix.sarif import to_sarif

ROOT = Path(__file__).resolve().parent.parent


def _demo_server():
    spec = importlib.util.spec_from_file_location(
        "demo_api", ROOT / "examples" / "demo_api.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    server = module.make_server(0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


def _jwt(secret: str, payload: dict, alg: str = "HS256") -> str:
    def enc(obj):
        raw = json.dumps(obj, separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()
    head, body = enc({"alg": alg, "typ": "JWT"}), enc(payload)
    digest = {"HS256": hashlib.sha256, "HS512": hashlib.sha512}[alg]
    sig = hmac.new(secret.encode(), f"{head}.{body}".encode(),
                   digest).digest()
    return f"{head}.{body}." + base64.urlsafe_b64encode(
        sig).rstrip(b"=").decode()


def _fetch_adapter(url, method="GET", data=None, headers=None, **kwargs):
    return fetch(url, method, headers or {}, 5.0, data=data,
                 follow_redirects=False,
                 raw_body=kwargs.get("raw_body"),
                 content_type=kwargs.get("content_type"))


class JwtAdvancedTest(unittest.TestCase):
    def test_weak_secret_cracked_offline(self):
        token = _jwt("secret", {"sub": "1", "role": "admin"})
        self.assertTrue(crack_jwt_secret(token))
        checks = {f.check for f in analyze_jwt_advanced(token, "dono")}
        self.assertIn("jwt-segredo-fraco", checks)
        self.assertIn("jwt-claims-fracas", checks)

    def test_strong_secret_not_cracked(self):
        token = _jwt("x9$kQ2!vR8#mZ4&pL7*wN3@jH6%tY1^sD5",
                     {"sub": "1", "aud": "api", "iss": "https://idp"})
        self.assertFalse(crack_jwt_secret(token))
        self.assertEqual(analyze_jwt_advanced(token, "dono"), [])

    def test_rs256_not_attempted(self):
        token = _jwt("secret", {"sub": "1"}, alg="HS512")
        self.assertTrue(crack_jwt_secret(token))
        header = base64.urlsafe_b64encode(
            b'{"alg":"RS256"}').rstrip(b"=").decode()
        body = base64.urlsafe_b64encode(
            b'{"sub":"1"}').rstrip(b"=").decode()
        self.assertFalse(crack_jwt_secret(f"{header}.{body}.assinatura"))


class SerializedTest(unittest.TestCase):
    def test_detects_blobs(self):
        self.assertIn("php", detect_serialized('O:8:"stdClass":0:{}'))
        self.assertIn("java", detect_serialized("rO0ABXNyABFqYXZh"))
        self.assertEqual(detect_serialized('{"ok": true}'), [])


class AdvancedDemoTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server, cls.base = _demo_server()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def test_scanner_finds_planted_flaws(self):
        scanner = AdvancedScanner(
            self.base, _fetch_adapter,
            jwt_tokens={"dono": _jwt("secret123", {"sub": "1"})},
            nosql_targets=[{"path": "/api/busca-usuario",
                            "params": {"nome": "ninguem"}}])
        checks = {f.check for f in scanner.run()}
        for expected in ("jwt-segredo-fraco", "graphql-introspection",
                         "graphql-batching", "graphql-sugestoes", "xxe",
                         "prototype-pollution", "desserializacao-php",
                         "host-header-injection", "oauth-sem-pkce",
                         "oauth-implicit", "oauth-password-grant",
                         "oauth-redirect-aberto", "nosql-injection"):
            self.assertIn(expected, checks)

    def test_cli_advanced_module_and_sarif(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            sarif_path = str(Path(tmp) / "r.sarif")
            code = main(["--target", self.base + "/api/busca-usuario"
                         "?nome=ninguem", "--modules", "advanced",
                         "--authorized", "--yes", "--delay", "0.05",
                         "--sarif", sarif_path, "--no-audit-log",
                         "-o", str(Path(tmp) / "r.md")])
            self.assertEqual(code, 1)
            doc = json.loads(Path(sarif_path).read_text())
            self.assertEqual(doc["version"], "2.1.0")
            rule_ids = {r["ruleId"] for r in doc["runs"][0]["results"]}
            self.assertIn("advanced/nosql-injection", rule_ids)
            self.assertIn("advanced/graphql-introspection", rule_ids)


class SarifTest(unittest.TestCase):
    def test_structure_and_fingerprint_stable(self):
        config = Config(base_url="https://api.exemplo.com",
                        identities=[Identity("dono"), Identity("outra")],
                        endpoints=[])
        finding = Finding("injection", "xss", "alta", "XSS refletido",
                          "/search?q=", "detalhe", remediation="encode")
        doc = json.loads(to_sarif(config, [], findings=[finding]))
        run = doc["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "authz-matrix")
        result = run["results"][0]
        self.assertEqual(result["level"], "error")
        self.assertEqual(
            result["locations"][0]["physicalLocation"]
            ["artifactLocation"]["uri"],
            "https://api.exemplo.com/search?q=")
        again = json.loads(to_sarif(config, [], findings=[finding]))
        self.assertEqual(
            result["partialFingerprints"],
            again["runs"][0]["results"][0]["partialFingerprints"])


class CveExpansionTest(unittest.TestCase):
    def test_db_grew_and_multi_range(self):
        entries = load_db()
        self.assertGreaterEqual(len(entries), 290)
        php = next(e for e in entries if e["cve"] == "CVE-2024-4577")
        # branch corrigida não pode casar; vulnerável casa
        self.assertTrue(version_in_range("8.2.19", php["affected"])
                        if isinstance(php["affected"], list) else True)
        self.assertTrue(version_in_range(
            "8.1.28", [">=8.1.0,<8.1.29", ">=8.2.0,<8.2.20"]))
        self.assertFalse(version_in_range(
            "8.1.29", [">=8.1.0,<8.1.29", ">=8.2.0,<8.2.20"]))

    def test_kev_marking(self):
        entries = load_db()
        kev = {"vulnerabilities": [{
            "cveID": "CVE-2021-41773",
            "knownRansomwareCampaignUse": "Known"}]}
        marked = apply_kev(entries, kev)
        entry = next(e for e in marked if e["cve"] == "CVE-2021-41773")
        self.assertTrue(entry["kev"] and entry["kev_ransomware"])
        findings = match_cves(
            [("apache-httpd", "2.4.49", "http://alvo")], marked)
        self.assertTrue(any("CISA KEV" in f.title for f in findings))

    def test_new_fingerprints(self):
        self.assertIn(("grafana", "8.2.0"), fingerprint("Grafana/8.2.0"))
        self.assertIn(("haproxy", "2.4.0"),
                      fingerprint("HAProxy version 2.4.0"))
        self.assertIn(("solr", "8.3.0"), fingerprint("Apache Solr/8.3.0"))


class ParallelFuzzTest(unittest.TestCase):
    def test_discover_parallel_same_results_faster(self):
        def slow_fetch(url, method, data):
            time.sleep(0.05)
            if url.endswith("/admin"):
                return Response(status=200, body="painel admin")
            return Response(status=404, body="nf")
        words = [f"p{i}" for i in range(20)] + ["admin"]
        started = time.monotonic()
        serial = discover_content("http://alvo", slow_fetch,
                                  wordlist=words, workers=1)
        serial_time = time.monotonic() - started
        started = time.monotonic()
        parallel = discover_content("http://alvo", slow_fetch,
                                    wordlist=words, workers=10)
        parallel_time = time.monotonic() - started
        self.assertEqual([f.target for f in serial],
                         [f.target for f in parallel])
        self.assertLess(parallel_time, serial_time / 2)

    def test_param_fuzz_parallel(self):
        def fake(url, method, data):
            if "debug=amx" in url:
                return Response(status=200, body="debug ligado interno")
            return Response(status=200, body="ok")
        findings = fuzz_parameters("http://alvo", "/hidden", fake,
                                   candidates=["debug", "x"], workers=4)
        self.assertTrue(any("debug" in f.target for f in findings))


class CompletionTest(unittest.TestCase):
    def test_all_shells(self):
        parser = build_parser()
        for shell in ("bash", "zsh", "fish"):
            script = completion_script(shell, parser)
            self.assertIn("authz-matrix", script)
            self.assertIn("sarif", script)
        self.assertEqual(main(["completion", "bash"]), 0)
        self.assertEqual(main(["completion", "powershell"]), 2)


if __name__ == "__main__":
    unittest.main()
