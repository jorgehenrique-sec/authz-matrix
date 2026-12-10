"""Testes da suíte completa: recon, injeção, fuzzing, CVE e integração."""

import json
import os
import socket
import sys
import tempfile
import threading
import unittest
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "examples"))
sys.path.insert(0, str(ROOT))

from demo_api import make_server  # noqa: E402
from authz_matrix.cli import fetch, main  # noqa: E402
from authz_matrix.core import Response  # noqa: E402
from authz_matrix.cve import (import_nvd, load_db, match_cves,  # noqa: E402
                              parse_version, version_in_range)
from authz_matrix.fuzz import discover_content, fuzz_parameters  # noqa: E402
from authz_matrix.injection import Injector  # noqa: E402
from authz_matrix.recon import (fingerprint, parse_nmap_xml,  # noqa: E402
                                parse_ports, scan_host, scan_port)


def fake_fetch(handler):
    def _fetch(url, method="GET", data=None):
        parsed = urllib.parse.urlparse(url)
        params = {k: v[0] for k, v in
                  urllib.parse.parse_qs(parsed.query).items()}
        if data:
            params.update(data)
        return handler(parsed.path, params, url)
    return _fetch


class ReconTest(unittest.TestCase):
    def test_parse_ports(self):
        self.assertEqual(parse_ports("443,22,8000-8002"),
                         [22, 443, 8000, 8001, 8002])
        self.assertIn(6379, parse_ports("top"))
        with self.assertRaises(ValueError):
            parse_ports("0")
        with self.assertRaises(ValueError):
            parse_ports("1-2000")  # teto anti-abuso

    def test_fingerprint(self):
        self.assertIn(("apache-httpd", "2.4.49"),
                      fingerprint("Server: Apache/2.4.49 (Unix)"))
        self.assertIn(("openssh", "9.7p1"),
                      fingerprint("SSH-2.0-OpenSSH_9.7p1 Ubuntu"))
        self.assertIn(("nginx", "1.18.0"), fingerprint("nginx/1.18.0"))
        self.assertEqual(fingerprint("servico desconhecido"), [])

    def test_scan_port_aberta_com_banner_e_fechada(self):
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(1)
        port = server.getsockname()[1]

        def serve():
            conn, _ = server.accept()
            conn.sendall(b"SSH-2.0-OpenSSH_8.9p1\r\n")
            conn.close()
            server.close()

        threading.Thread(target=serve, daemon=True).start()
        result = scan_port("127.0.0.1", port, timeout=2)
        self.assertEqual(result.state, "open")
        self.assertEqual(result.product, "openssh")
        self.assertEqual(result.version, "8.9p1")
        closed = scan_port("127.0.0.1", port, timeout=1)
        self.assertIn(closed.state, ("closed", "filtered"))

    def test_scan_host_recusa_cidr(self):
        with self.assertRaises(ValueError):
            scan_host("10.0.0.0/24", [80])

    def test_parse_nmap_xml(self):
        xml = """<nmaprun><host><ports>
        <port protocol="tcp" portid="22"><state state="open"/>
        <service name="ssh" product="OpenSSH" version="9.7p1"/></port>
        <port protocol="tcp" portid="80"><state state="closed"/>
        <service name="http"/></port></ports></host></nmaprun>"""
        results = parse_nmap_xml(xml)
        self.assertEqual(results[0].state, "open")
        self.assertEqual(results[0].product, "openssh")
        self.assertEqual(results[1].state, "closed")


class CveTest(unittest.TestCase):
    def test_parse_version(self):
        self.assertEqual(parse_version("2.4.49"), (2, 4, 49))
        self.assertEqual(parse_version("9.7p1"), (9, 7, 1))
        self.assertLess(parse_version("1.0.1f"), parse_version("1.0.1g"))

    def test_version_in_range(self):
        self.assertTrue(version_in_range("2.4.49", "==2.4.49"))
        self.assertTrue(version_in_range("9.7p1", ">=8.5,<9.8"))
        self.assertFalse(version_in_range("9.8p1", ">=8.5,<9.8"))
        self.assertFalse(version_in_range("", "<1.0"))
        self.assertTrue(version_in_range("1.18.0", ">=0.6.18,<1.20.1"))

    def test_base_embutida_valida_e_grande(self):
        entries = load_db()
        self.assertGreaterEqual(len(entries), 200)
        cves = {e["cve"] for e in entries}
        self.assertIn("CVE-2021-41773", cves)
        self.assertIn("CVE-2024-6387", cves)
        self.assertIn("CVE-2021-44228", cves)

    def test_match_por_versao_e_porta_sem_manual(self):
        entries = load_db()
        findings = match_cves(
            [("apache-httpd", "2.4.49", "127.0.0.1:80"),
             ("nginx", "1.25.0", "127.0.0.1:443")],
            entries, open_ports=[445])
        checks = {f.check for f in findings}
        self.assertIn("cve-2021-41773", checks)
        self.assertIn("cve-2017-0144", checks)       # porta 445
        self.assertNotIn("cve-2021-23017", checks)   # nginx novo
        for finding in findings:
            self.assertIn(finding.confidence, ("versao", "provavel"))

    def test_import_nvd(self):
        feed = {"vulnerabilities": [{"cve": {
            "id": "CVE-2099-0001",
            "descriptions": [{"lang": "en", "value": "Produto X RCE"}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
            "configurations": [{"nodes": [{"cpeMatch": [{
                "vulnerable": True,
                "criteria": "cpe:2.3:a:vendor:produto_x:*:*:*:*:*:*:*:*",
                "versionEndExcluding": "2.0"}]}]}]}}]}
        entries = import_nvd(feed)
        self.assertEqual(entries[0]["product"], "produto-x")
        self.assertEqual(entries[0]["affected"], "<2.0")
        self.assertEqual(entries[0]["severity"], "critica")


class InjectionUnitTest(unittest.TestCase):
    def run_injector(self, handler, target, **kwargs):
        injector = Injector("http://alvo", fake_fetch(handler), **kwargs)
        return injector.run([target])

    def test_xss_refletido_e_seguro(self):
        def vuln(path, params, url):
            return Response(200, f"<div>{params.get('q', '')}</div>")
        findings = self.run_injector(
            vuln, {"path": "/s", "params": {"q": "x"}}, checks=["xss"])
        self.assertEqual([f.check for f in findings], ["xss-refletido"])

        def safe(path, params, url):
            import html
            return Response(200, f"<div>{html.escape(params.get('q', ''))}</div>")
        findings = self.run_injector(
            safe, {"path": "/s", "params": {"q": "x"}}, checks=["xss"])
        self.assertEqual(findings, [])

    def test_sqli_booleano_sem_erro(self):
        def handler(path, params, url):
            pid = params.get("id", "")
            if "1=2" in pid or "'1'='2" in pid:
                return Response(200, '{"produtos": []}')
            return Response(200, '{"id": 1, "nome": "produto", "preco": 10}')
        findings = self.run_injector(
            handler, {"path": "/p", "params": {"id": "1"}}, checks=["sqli"])
        self.assertEqual([f.check for f in findings], ["sqli-booleano"])

    def test_ssti_traversal_redirect_ssrf_cmdi_crlf(self):
        def handler(path, params, url):
            if path == "/render":
                import re
                m = re.search(r"(\d+)\*(\d+)", params.get("name", ""))
                body = str(int(m.group(1)) * int(m.group(2))) if m else "ola"
                return Response(200, body)
            if path == "/download":
                if ".." in params.get("file", ""):
                    return Response(200, "root:x:0:0:root:/root:/bin/bash")
                return Response(200, "arquivo")
            if path == "/go":
                return Response(302, "", location_full=params.get("next", ""))
            if path == "/fetch":
                return Response(200, "AMX-OK" if "marcador" in
                                params.get("url", "") else "generico")
            if path == "/ping":
                import re
                m = re.search(r"echo (amx[0-9a-f]+)", params.get("host", ""))
                return Response(200, f"ping\n{m.group(1)}\n" if m else "ping ok")
            if path == "/redir":
                headers = {}
                if "%0d%0a" in url:
                    headers["x-amx-injetado"] = "1"
                    # nome real do header contém o token; simulamos abaixo
                return Response(302, "", headers=headers)
            return Response(404, "nf")

        targets = [
            ({"path": "/render", "params": {"name": "x"}}, "ssti"),
            ({"path": "/download", "params": {"file": "a.txt"}},
             "path-traversal"),
            ({"path": "/go", "params": {"next": "/"}}, "open-redirect"),
            ({"path": "/ping", "params": {"host": "127.0.0.1"}},
             "command-injection"),
        ]
        for target, expected in targets:
            findings = self.run_injector(handler, target)
            self.assertIn(expected, [f.check for f in findings], target)
        findings = self.run_injector(
            handler, {"path": "/fetch", "params": {"url": "https://x"}},
            ssrf_allowlist=[{"url": "http://meu/marcador",
                             "marker": "AMX-OK"}])
        self.assertIn("ssrf", [f.check for f in findings])
        # SSRF sem allowlist nunca dispara
        findings = self.run_injector(
            handler, {"path": "/fetch", "params": {"url": "https://x"}},
            checks=["ssrf"])
        self.assertEqual(findings, [])

    def test_alvo_sem_params_recusa(self):
        injector = Injector("http://alvo", fake_fetch(
            lambda p, q, u: Response(200, "ok")))
        with self.assertRaises(ValueError):
            injector.run([{"path": "/x", "params": {}}])


class FuzzUnitTest(unittest.TestCase):
    def test_descoberta_com_catch_all_sem_falso_positivo(self):
        def handler(path, params, url):
            if path == "/admin-panel":
                return Response(200, "painel admin demo")
            if path == "/protegido":
                return Response(403, "negado")
            return Response(200, "app spa generica sempre igual")
        findings = discover_content(
            "http://alvo", fake_fetch(handler),
            wordlist=["admin-panel", "protegido", "nao-existe", "outro"])
        targets = {f.target for f in findings}
        self.assertEqual(targets, {"/admin-panel", "/protegido"})

    def test_fuzz_parametros(self):
        def handler(path, params, url):
            if "debug" in params:
                return Response(200, '{"status": "ok", "debug": true, '
                                     '"interno": "segredo demo"}')
            return Response(200, '{"status": "ok"}')
        findings = fuzz_parameters("http://alvo", "/hidden",
                                   fake_fetch(handler),
                                   candidates=["debug", "q", "page"])
        self.assertEqual([f.target for f in findings], ["/hidden?debug="])


class SuiteIntegrationTest(unittest.TestCase):
    """Smoke real: demo expandida + CLI com todos os módulos."""

    @classmethod
    def setUpClass(cls):
        cls.server = make_server(0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()
        # Tokens da demo (material de laboratório local).
        os.environ["OWNER_TOKEN"] = "Bearer " + "token" + "-dono"
        os.environ["OTHER_TOKEN"] = "Bearer " + "token" + "-outra"
        os.environ["ADMIN_TOKEN"] = "Bearer " + "token" + "-admin"
        os.environ["AUTHN_USER"] = "dono"
        os.environ["AUTHN_PASS"] = "demo123"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def write_suite_config(self, tmp):
        config = json.loads((ROOT / "examples" / "config-suite.exemplo.json")
                            .read_text(encoding="utf-8"))
        config["base_url"] = f"http://127.0.0.1:{self.port}"
        config["recon"] = {"host": "127.0.0.1",
                           "ports": f"{self.port},1"}
        config["injection"]["ssrf_allowlist"] = [{
            "url": f"http://127.0.0.1:{self.port}/marcador-ssrf",
            "marker": "AMX-SSRF-OK"}]
        path = Path(tmp) / "config-suite.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        return str(path)

    def test_suite_completa_contra_demo(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = self.write_suite_config(tmp)
            json_out = str(Path(tmp) / "relatorio.json")
            md_out = str(Path(tmp) / "relatorio.md")
            html_out = str(Path(tmp) / "relatorio.html")
            baseline = str(Path(tmp) / "baseline.json")
            code = main(["--config", config, "--authorized",
                         "--modules", "all", "--delay", "0.05",
                         "-o", md_out, "--json", json_out,
                         "--html", html_out, "--baseline-out", baseline])
            self.assertEqual(code, 1)
            doc = json.loads(Path(json_out).read_text(encoding="utf-8"))
            checks = {f["check"] for f in doc["findings"]}
            for expected in ("xss-refletido", "sqli-erro", "ssti",
                             "path-traversal", "open-redirect", "ssrf",
                             "command-injection", "crlf",
                             "conteudo-descoberto", "parametro-oculto",
                             "xss-armazenado", "xss-dom",
                             "sessao-fixacao", "enumeracao-usuario",
                             "websocket-origem-nao-validada",
                             "cve-2021-41773"):
                self.assertIn(expected, checks)
            self.assertTrue(any(r["state"] == "open" and
                                r["port"] == self.port
                                for r in doc["recon"]))
            self.assertTrue(any(c["verdict"] == "vulnerable"
                                for c in doc["cells"]))
            self.assertIn(doc["grade"], ("D", "F"))
            md = Path(md_out).read_text(encoding="utf-8")
            for section in ("Reconhecimento", "Injeção", "CVEs conhecidas",
                            "Fuzzing", "Matriz completa",
                            "Cadeias de ataque", "Autenticação e sessão",
                            "WebSocket"):
                self.assertIn(section, md)
            self.assertIn("Achados da suíte",
                          Path(html_out).read_text(encoding="utf-8"))
            # Baseline: mesma execução de novo => sem regressão
            code = main(["--config", config, "--authorized",
                         "--modules", "all", "--delay", "0.05",
                         "--baseline", baseline, "--only-regressions",
                         "-o", md_out])
            self.assertEqual(code, 0)

    def test_target_sem_config_e_sem_authorized(self):
        target = f"http://127.0.0.1:{self.port}/search?q=teste"
        self.assertEqual(main(["--target", target,
                               "--modules", "injection"]), 2)
        with tempfile.TemporaryDirectory() as tmp:
            json_out = str(Path(tmp) / "r.json")
            code = main(["--target", target, "--authorized",
                         "--modules", "injection,cve",
                         "--delay", "0.05", "--json", json_out,
                         "-o", str(Path(tmp) / "r.md")])
            self.assertEqual(code, 1)
            doc = json.loads(Path(json_out).read_text(encoding="utf-8"))
            checks = {f["check"] for f in doc["findings"]}
            self.assertIn("xss-refletido", checks)
            self.assertIn("cve-2021-41773", checks)  # banner Apache/2.4.49

    def test_busca_segura_sem_falso_positivo_xss(self):
        injector = Injector(
            f"http://127.0.0.1:{self.port}",
            lambda url, method="GET", data=None:
                fetch(url, method, {}, 5, data=data),
            checks=["xss"])
        findings = injector.run([{"path": "/search-safe",
                                  "params": {"q": "teste"}}])
        self.assertEqual(findings, [])


if __name__ == "__main__":
    unittest.main()
