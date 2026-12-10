import json
import unittest
from pathlib import Path

from authz_matrix.baseline import (baseline_document, diff_against,
                                   load_baseline)
from authz_matrix.checks import run_matrix
from authz_matrix.core import Cell, Response, validate_config
from authz_matrix.openapi import endpoints_from_openapi
from authz_matrix.report import grade, to_json, to_markdown

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def make_cell(verdict, endpoint="fatura", identity="outra", check="bola"):
    return Cell(endpoint=endpoint, identity=identity, check=check,
                verdict=verdict, detail="x", status=200)


class OpenApiTest(unittest.TestCase):
    def setUp(self):
        spec = json.loads((EXAMPLES / "openapi.exemplo.json").read_text())
        self.endpoints = endpoints_from_openapi(spec, owner_id="1001",
                                                owner_identity="dono")
        self.by_name = {e["name"]: e for e in self.endpoints}

    def test_so_get_head(self):
        self.assertNotIn("deleteUser", self.by_name)
        self.assertEqual(len(self.endpoints), 3)

    def test_parametro_vira_id_e_bola(self):
        ep = self.by_name["getInvoice"]
        self.assertEqual(ep["url_template"], "/api/invoices/{id}")
        self.assertIn("bola", ep["checks"])
        self.assertEqual(ep["owner_id"], "1001")

    def test_admin_vira_bfla(self):
        ep = self.by_name["adminReports"]
        self.assertIn("bfla", ep["checks"])
        self.assertEqual(ep["requires_role"], "admin")

    def test_campos_sensiveis_do_schema(self):
        ep = self.by_name["getUser"]
        self.assertEqual(sorted(ep["sensitive_fields"]),
                         ["cpf", "password_hash"])

    def test_spec_invalida(self):
        with self.assertRaises(ValueError):
            endpoints_from_openapi({"openapi": "3.0.0"})


class BaselineTest(unittest.TestCase):
    def test_regressao_e_correcao(self):
        before = [make_cell("protected"),
                  make_cell("vulnerable", endpoint="perfil")]
        baseline = load_baseline(json.dumps(baseline_document(before, "https://x")))
        after = [make_cell("vulnerable"),
                 make_cell("protected", endpoint="perfil"),
                 make_cell("protected", endpoint="novo")]
        diff = diff_against(after, baseline)
        self.assertTrue(diff.has_regression)
        self.assertEqual([c.endpoint for c in diff.regressions], ["fatura"])
        self.assertEqual([c.endpoint for c in diff.fixed], ["perfil"])
        self.assertEqual([c.endpoint for c in diff.new_cells], ["novo"])

    def test_baseline_invalido(self):
        with self.assertRaises(ValueError):
            load_baseline('{"tool":"outra"}')
        with self.assertRaises(ValueError):
            load_baseline("não é json")


class ReportTest(unittest.TestCase):
    def setUp(self):
        self.config = validate_config(
            json.loads((EXAMPLES / "config.exemplo.json").read_text()))
        self.cells = [make_cell("vulnerable"), make_cell("protected")]

    def test_markdown_pt_com_achado_e_correcao(self):
        md = to_markdown(self.config, self.cells)
        self.assertIn("Matriz de autorização", md)
        self.assertIn("BOLA", md)
        self.assertIn("Correção:", md)
        self.assertIn("autorização expressa", md)

    def test_json_estruturado(self):
        doc = json.loads(to_json(self.config, self.cells))
        self.assertEqual(doc["summary"]["vulnerable"], 1)
        self.assertIn(doc["grade"], "ABCDF")

    def test_nota_a_sem_achado(self):
        self.assertEqual(grade([make_cell("protected")]), "A")


if __name__ == "__main__":
    unittest.main()
