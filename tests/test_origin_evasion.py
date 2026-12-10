"""Origin-finder, evasão de WAF, takeover e vhost (v2.5)."""
import sys
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "examples"))

from authz_matrix.core import Response
from authz_matrix.evasion import check_vhosts, check_waf_evasion
from authz_matrix.origin import (cdn_vendor, find_origin, parse_spf)


def fake_resolver(records):
    def resolve(name, rtype):
        return list(records.get((name.lower().rstrip("."), rtype), []))
    return resolve


class OriginTests(unittest.TestCase):
    def test_cdn_ranges(self):
        self.assertEqual(cdn_vendor("104.16.1.2"), "Cloudflare")
        self.assertEqual(cdn_vendor("151.101.1.1"), "Fastly")
        self.assertEqual(cdn_vendor("203.0.113.10"), "")

    def test_parse_spf(self):
        spf = parse_spf(["v=spf1 ip4:45.33.10.7 include:_spf.google.com "
                         "a:mail.exemplo.com ~all"])
        self.assertEqual(spf["ips"], ["45.33.10.7"])
        self.assertEqual(spf["hosts"], ["mail.exemplo.com"])

    def test_origin_found_behind_cloudflare(self):
        records = {
            ("www.exemplo.com", "A"): ["104.16.1.2"],
            ("exemplo.com", "MX"): ["mail.exemplo.com"],
            ("mail.exemplo.com", "A"): ["45.33.10.7"],
            ("exemplo.com", "TXT"): ["v=spf1 ip4:45.33.10.7 -all"],
            ("direct.exemplo.com", "A"): ["45.33.10.7"],
        }
        findings = find_origin("www.exemplo.com",
                               resolver=fake_resolver(records), sans=[])
        checks = {f.check for f in findings}
        self.assertIn("origem-exposta", checks)
        exposed = next(f for f in findings if f.check == "origem-exposta")
        self.assertIn("45.33.10.7", exposed.title)
        self.assertEqual(exposed.severity, "alta")

    def test_origin_hidden_no_false_positive(self):
        records = {
            ("www.exemplo.com", "A"): ["104.16.1.2"],
            ("exemplo.com", "MX"): ["mail.exemplo.com"],
            ("mail.exemplo.com", "A"): ["104.17.1.2"],  # também CDN
            ("exemplo.com", "TXT"): ["v=spf1 include:_spf.google.com -all"],
        }
        findings = find_origin("www.exemplo.com",
                               resolver=fake_resolver(records), sans=[])
        checks = {f.check for f in findings}
        self.assertNotIn("origem-exposta", checks)
        self.assertIn("origem-oculta", checks)

    def test_wildcard_not_counted(self):
        def resolve(name, rtype):
            if rtype == "A" and name.endswith(".exemplo.com"):
                return ["45.33.10.99"]  # wildcard p/ tudo
            if name == "www.exemplo.com":
                return ["104.16.1.2"]
            return []
        findings = find_origin("www.exemplo.com", resolver=resolve, sans=[])
        self.assertNotIn("origem-exposta", {f.check for f in findings})

    def test_takeover_confirmed_by_fingerprint(self):
        records = {
            ("www.exemplo.com", "A"): ["104.16.1.2"],
            ("blog.exemplo.com", "CNAME"): ["exemplo.github.io"],
        }
        def fetch(url, method="GET", data=None, headers=None):
            return Response(404, "There isn't a GitHub Pages site here")
        findings = find_origin("www.exemplo.com",
                               resolver=fake_resolver(records),
                               fetch=fetch, labels=["blog"], sans=[])
        takeover = [f for f in findings if f.check == "subdomain-takeover"]
        self.assertEqual(len(takeover), 1)
        self.assertEqual(takeover[0].severity, "alta")

    def test_takeover_not_flagged_when_service_alive(self):
        records = {
            ("www.exemplo.com", "A"): ["104.16.1.2"],
            ("blog.exemplo.com", "CNAME"): ["exemplo.github.io"],
        }
        def fetch(url, method="GET", data=None, headers=None):
            return Response(200, "<html>blog no ar</html>")
        findings = find_origin("www.exemplo.com",
                               resolver=fake_resolver(records),
                               fetch=fetch, labels=["blog"], sans=[])
        self.assertNotIn("subdomain-takeover", {f.check for f in findings})


class EvasionTests(unittest.TestCase):
    def test_naive_waf_bypassed_by_variants(self):
        import urllib.parse
        def fetch(url, method="GET", data=None, headers=None):
            decoded = urllib.parse.unquote(url)
            if "<script>" in decoded or "UNION SELECT" in decoded:
                return Response(403, "Attention Required! cloudflare")
            return Response(200, f"<html>{decoded}</html>")
        findings = check_waf_evasion("https://exemplo.com", fetch)
        self.assertEqual(findings[0].check, "waf-evasao")
        self.assertEqual(findings[0].severity, "alta")

    def test_strong_waf_blocks_all(self):
        def fetch(url, method="GET", data=None, headers=None):
            if "amx_q=teste" in url:
                return Response(200, "ok")
            return Response(403, "blocked by waf")
        findings = check_waf_evasion("https://exemplo.com", fetch)
        self.assertEqual(findings[0].severity, "info")

    def test_no_waf_reported(self):
        def fetch(url, method="GET", data=None, headers=None):
            import urllib.parse
            return Response(200, urllib.parse.unquote(url))
        findings = check_waf_evasion("https://exemplo.com", fetch)
        self.assertEqual(findings[0].check, "waf-ausente")

    def test_vhost_discovery(self):
        def fetch(url, method="GET", data=None, headers=None):
            host = (headers or {}).get("Host", "")
            if host.startswith("admin."):
                return Response(200, '{"painel":"interno"}')
            return Response(404, "default vhost")
        findings = check_vhosts("https://www.exemplo.com", fetch)
        self.assertTrue(any(f.check == "vhost-oculto" for f in findings))

    def test_vhost_no_false_positive(self):
        def fetch(url, method="GET", data=None, headers=None):
            return Response(200, "mesma pagina")
        self.assertEqual(check_vhosts("https://www.exemplo.com", fetch), [])


class DemoIntegrationTests(unittest.TestCase):
    def test_demo_naive_waf_and_vhost(self):
        import demo_api
        from authz_matrix.cli import fetch as core_fetch
        server = demo_api.make_server(0)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            def fetch(url, method="GET", data=None, headers=None):
                return core_fetch(url, method, headers or {}, 5.0)
            base = f"http://127.0.0.1:{port}"
            evasion = check_waf_evasion(base, fetch)
            self.assertEqual(evasion[0].check, "waf-evasao")
            vhosts = check_vhosts(base, fetch, domain="www.exemplo.com")
            self.assertTrue(any("admin.exemplo.com" in f.target
                                for f in vhosts))
        finally:
            server.shutdown()


if __name__ == "__main__":
    unittest.main()
