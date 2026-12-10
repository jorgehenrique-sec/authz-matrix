"""Testes do caçador de falhas novas e das salvaguardas de escopo.

A demo contém falhas plantadas que o scanner NÃO conhece (nenhum
endpoint da demo é hardcoded nos checks): preço negativo, relatório
que quebra com tipo inesperado, pedido sequencial, cupom reutilizável
e estoque com race. Controles seguros não podem gerar falso positivo.
"""

import json
import os
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "examples"))
sys.path.insert(0, str(ROOT))

from demo_api import make_server  # noqa: E402
from authz_matrix.cli import fetch, main  # noqa: E402
from authz_matrix.hunter import Hunter, mutations  # noqa: E402
from authz_matrix.scope import (audit, load_scope, scope_checksum,  # noqa: E402
                                scope_template, sign_scope)


class HunterDemoTest(unittest.TestCase):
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

    def fetch_url(self, url, method="GET", data=None, headers=None):
        return fetch(url, method, headers or {}, 5, data=data,
                     follow_redirects=False)

    def test_caca_falhas_plantadas_desconhecidas(self):
        identities = [("dono", "user",
                       {"Authorization": "Bearer token-dono"}),
                      ("anonimo", "anonymous", {})]
        hunter = Hunter(self.base, self.fetch_url, identities=identities,
                        max_cases=400, aggressive=True)
        findings = hunter.run(
            seeds=[
                {"path": "/api/loja/preco", "params": {"quantidade": "2"}},
                {"path": "/api/relatorio", "params": {"formato": "json"}},
                {"path": "/api/pedidos/1001", "params": {"id": "1001"}},
            ],
            logic_targets=[
                {"kind": "reuso", "path": "/api/cupom/aplicar",
                 "params": {"codigo": "TESTE-HUNTER"}},
                {"kind": "race", "path": "/api/estoque/reservar",
                 "params": {"item": "item-hunter-1"}, "parallel": 5},
            ])
        checks = {f.check for f in findings}
        self.assertIn("valor-negativo", checks)
        self.assertTrue(checks & {"anomalia-stack-trace", "anomalia-500"})
        self.assertIn("id-sequencial", checks)
        self.assertIn("reuso", checks)
        self.assertIn("race-condition", checks)
        for f in findings:
            self.assertEqual(f.module, "hunter")
            self.assertIn(f.confidence, ("confirmado", "provavel"))

    def test_controle_seguro_sem_falso_positivo(self):
        hunter = Hunter(self.base, self.fetch_url, max_cases=300)
        findings = hunter.run(seeds=[
            {"path": "/api/loja/preco-seguro",
             "params": {"quantidade": "2"}}])
        bad = [f for f in findings
               if f.check in ("valor-negativo", "anomalia-500",
                              "anomalia-stack-trace")]
        self.assertEqual(bad, [])

    def test_modo_seguro_pula_reuso_e_race(self):
        hunter = Hunter(self.base, self.fetch_url, aggressive=False)
        hunter.run(seeds=[], logic_targets=[
            {"kind": "reuso", "path": "/api/cupom/aplicar",
             "params": {"codigo": "X"}},
            {"kind": "race", "path": "/api/estoque/reservar",
             "params": {"item": "y"}}])
        self.assertEqual(len(hunter.skipped), 2)

    def test_mutacoes_cobrem_tipo_limite_encoding(self):
        labels = {label for label, _ in mutations("42")}
        for expected in ("tipo-array", "tipo-objeto", "limite-negativo",
                         "encoding-duplo", "json-aninhado", "longo"):
            self.assertIn(expected, labels)

    def test_cli_hunter_e_escopo(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope_path = str(Path(tmp) / "escopo.json")
            doc = scope_template(f"127.0.0.1:{self.port}")
            doc["operator"] = "Jorge (teste)"
            doc["authorization_ref"] = "demo local própria"
            doc["checksum"] = scope_checksum(doc)
            Path(scope_path).write_text(json.dumps(doc), encoding="utf-8")
            audit_path = str(Path(tmp) / "audit.log")
            json_out = str(Path(tmp) / "r.json")
            code = main(["scan", f"{self.base}/api/loja/preco?quantidade=2",
                         "--authorized", "--yes", "--modules", "hunter",
                         "--scope", scope_path, "--audit-log", audit_path,
                         "--delay", "0.05", "--json", json_out,
                         "-o", str(Path(tmp) / "r.md"),
                         "--html", str(Path(tmp) / "r.html")])
            self.assertEqual(code, 1)
            doc_out = json.loads(Path(json_out).read_text(encoding="utf-8"))
            self.assertIn("valor-negativo",
                          {f["check"] for f in doc_out["findings"]})
            self.assertIn("ai", doc_out)
            events = [json.loads(l) for l in
                      Path(audit_path).read_text(encoding="utf-8").splitlines()]
            self.assertEqual(events[-1]["event"], "execucao")
            self.assertEqual(events[-1]["operator"], "Jorge (teste)")

    def test_cli_recusa_fora_do_escopo(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope_path = str(Path(tmp) / "escopo.json")
            doc = scope_template("outro-host.exemplo.com")
            doc["operator"] = "Jorge (teste)"
            doc["authorization_ref"] = "demo local própria"
            doc["checksum"] = scope_checksum(doc)
            Path(scope_path).write_text(json.dumps(doc), encoding="utf-8")
            audit_path = str(Path(tmp) / "audit.log")
            code = main(["scan", f"{self.base}/", "--authorized", "--yes",
                         "--modules", "surface", "--scope", scope_path,
                         "--audit-log", audit_path, "--stdout"])
            self.assertEqual(code, 2)
            events = [json.loads(l) for l in
                      Path(audit_path).read_text(encoding="utf-8").splitlines()]
            self.assertEqual(events[-1]["event"], "recusado-fora-de-escopo")


class ScopeTest(unittest.TestCase):
    def write_scope(self, tmp, **overrides):
        doc = scope_template("api.exemplo.com")
        doc.update({"operator": "Jorge", "authorization_ref": "próprio"})
        doc.update(overrides)
        doc["checksum"] = scope_checksum(doc)
        path = str(Path(tmp) / "escopo.json")
        Path(path).write_text(json.dumps(doc), encoding="utf-8")
        return path

    def test_alvo_dentro_e_fora(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = load_scope(self.write_scope(tmp))
            scope.check("https://api.exemplo.com/x", {"surface"})
            with self.assertRaises(ValueError):
                scope.check("https://outro.exemplo.com/x", {"surface"})

    def test_wildcard_e_porta(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = load_scope(self.write_scope(
                tmp, targets=["*.exemplo.com", "127.0.0.1:8765"]))
            scope.check("https://api.exemplo.com", {"surface"})
            scope.check("http://127.0.0.1:8765", {"surface"})
            with self.assertRaises(ValueError):
                scope.check("http://127.0.0.1:9999", {"surface"})

    def test_validade_modulos_e_agressivo(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = load_scope(self.write_scope(
                tmp, expires="2020-01-01", modules=["surface"]))
            with self.assertRaises(ValueError):
                scope.check("https://api.exemplo.com", {"surface"})
            scope = load_scope(self.write_scope(tmp, modules=["surface"]))
            with self.assertRaises(ValueError):
                scope.check("https://api.exemplo.com", {"injection"})
            with self.assertRaises(ValueError):
                scope.check("https://api.exemplo.com", {"surface"},
                            aggressive=True)

    def test_checksum_detecta_adulteracao(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = self.write_scope(tmp)
            doc = json.loads(Path(path).read_text(encoding="utf-8"))
            doc["targets"] = ["vitima.exemplo.com"]  # adultera sem assinar
            Path(path).write_text(json.dumps(doc), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_scope(path)
            sign_scope(path)  # redeclarar conscientemente volta a valer
            self.assertEqual(load_scope(path).targets,
                             ["vitima.exemplo.com"])

    def test_tetos_duros(self):
        with tempfile.TemporaryDirectory() as tmp:
            scope = load_scope(self.write_scope(
                tmp, max_rps=10000, max_requests=999999))
            self.assertLessEqual(scope.effective_max_rps, 20)
            self.assertLessEqual(scope.effective_max_requests, 5000)

    def test_auditoria_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "sub" / "audit.log")
            audit("execucao", path=path, operator="Jorge",
                  target="https://api.exemplo.com")
            record = json.loads(Path(path).read_text(encoding="utf-8"))
            self.assertEqual(record["event"], "execucao")
            self.assertIn("ts", record)


if __name__ == "__main__":
    unittest.main()
