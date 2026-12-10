"""Smoke/integração real: sobe a API demo local e roda a CLI de verdade."""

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
from authz_matrix.cli import main  # noqa: E402


class IntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = make_server(0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever,
                                      daemon=True)
        cls.thread.start()
        os.environ.update(OWNER_TOKEN="Bearer token-dono",
                          OTHER_TOKEN="Bearer token-outra",
                          ADMIN_TOKEN="Bearer token-admin")

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def write_config(self, tmp):
        config = json.loads((ROOT / "examples" / "config.exemplo.json")
                            .read_text(encoding="utf-8"))
        config["base_url"] = f"http://127.0.0.1:{self.port}"
        path = Path(tmp) / "config.json"
        path.write_text(json.dumps(config), encoding="utf-8")
        return str(path)

    def test_cli_detecta_bola_bfla_bopla_e_respeita_enforcement(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = self.write_config(tmp)
            json_out = str(Path(tmp) / "relatorio.json")
            md_out = str(Path(tmp) / "relatorio.md")
            baseline = str(Path(tmp) / "baseline.json")
            code = main(["--config", config, "--authorized", "--confirm",
                         "--delay", "0.05", "-o", md_out, "--json", json_out,
                         "--baseline-out", baseline])
            self.assertEqual(code, 1)  # há achados => exit CI 1
            doc = json.loads(Path(json_out).read_text(encoding="utf-8"))
            cells = {(c["endpoint"], c["identity"], c["check"]): c["verdict"]
                     for c in doc["cells"]}
            # Achados reais da demo
            self.assertEqual(cells[("fatura do cliente", "outra-conta", "bola")],
                             "vulnerable")
            self.assertEqual(cells[("perfil do usuário", "outra-conta", "bopla")],
                             "vulnerable")
            self.assertEqual(cells[("relatórios admin", "outra-conta", "bfla")],
                             "vulnerable")
            self.assertEqual(cells[("relatórios admin", "anonimo", "bfla")],
                             "protected")
            # Sem falso positivo
            self.assertEqual(cells[("documento do cliente", "outra-conta", "bola")],
                             "protected")
            self.assertEqual(cells[("legado com enforcement", "outra-conta", "bola")],
                             "protected")
            self.assertEqual(cells[("status público", "outra-conta", "bola")],
                             "expected")
            # Evidência redigida: CPF/hash não vazam no relatório
            report = Path(md_out).read_text(encoding="utf-8")
            self.assertNotIn("123.456.789-00", report)
            self.assertNotIn("hashficticio", report)
            # Baseline: rodar de novo comparando => sem regressão
            code = main(["--config", config, "--authorized", "--delay", "0.05",
                         "--baseline", baseline, "--only-regressions",
                         "-o", md_out])
            self.assertEqual(code, 0)

    def test_sem_authorized_recusa(self):
        with tempfile.TemporaryDirectory() as tmp:
            config = self.write_config(tmp)
            self.assertEqual(main(["--config", config]), 2)

    def test_from_openapi_gera_config(self):
        code = main(["--from-openapi",
                     str(ROOT / "examples" / "openapi.exemplo.json"),
                     "--owner-id", "1001"])
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
