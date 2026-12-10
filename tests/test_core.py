import json
import unittest

from authz_matrix.checks import confirm_findings, run_matrix
from authz_matrix.core import (Response, find_sensitive_fields,
                               looks_like_enforcement, redact, similarity,
                               validate_config)

BASE = {
    "base_url": "https://api.exemplo.com",
    "identities": [
        {"name": "dono", "role": "user",
         "headers_env": {"Authorization": "OWNER_TOKEN"}},
        {"name": "outra", "role": "user",
         "headers_env": {"Authorization": "OTHER_TOKEN"}},
        {"name": "admin", "role": "admin",
         "headers_env": {"Authorization": "ADMIN_TOKEN"}},
        {"name": "anon", "role": "anonymous"},
    ],
    "endpoints": [
        {"name": "fatura", "url_template": "/api/invoices/{id}",
         "owner_id": "1001", "owner_identity": "dono",
         "owner_marker": "cliente-dono", "checks": ["bola", "bopla"]},
        {"name": "relatorios", "url_template": "/api/admin/reports",
         "requires_role": "admin", "checks": ["bfla"]},
    ],
}


def config(**overrides):
    data = json.loads(json.dumps(BASE))
    data.update(overrides)
    return validate_config(data)


def fetch_from(table):
    """table: {(endpoint, identidade): Response}"""
    def _fetch(endpoint, identity):
        return table.get((endpoint.name, identity.name),
                         Response(status=403, body='{"error":"forbidden"}'))
    return _fetch


def cell(cells, endpoint, identity, check):
    for c in cells:
        if (c.endpoint, c.identity, c.check) == (endpoint, identity, check):
            return c
    raise AssertionError(f"célula não encontrada: {endpoint} {identity} {check}")


OWNER_BODY = '{"id":1001,"valor":99.9,"cliente":"cliente-dono"}'


class BolaTest(unittest.TestCase):
    def run_with(self, outra, dono=None, admin=None, anon=None):
        table = {("fatura", "dono"): dono or Response(200, OWNER_BODY),
                 ("fatura", "outra"): outra,
                 ("fatura", "admin"): admin or Response(200, OWNER_BODY),
                 ("fatura", "anon"): anon or Response(401)}
        return run_matrix(config(), fetch_from(table))

    def test_idor_mesmo_conteudo(self):
        cells = self.run_with(Response(200, OWNER_BODY))
        self.assertEqual(cell(cells, "fatura", "outra", "bola").verdict,
                         "vulnerable")

    def test_403_protegido(self):
        cells = self.run_with(Response(403))
        self.assertEqual(cell(cells, "fatura", "outra", "bola").verdict,
                         "protected")

    def test_404_protegido(self):
        cells = self.run_with(Response(404))
        self.assertEqual(cell(cells, "fatura", "outra", "bola").verdict,
                         "protected")

    def test_dono_e_admin_esperado(self):
        cells = self.run_with(Response(403))
        self.assertEqual(cell(cells, "fatura", "dono", "bola").verdict, "expected")
        self.assertEqual(cell(cells, "fatura", "admin", "bola").verdict, "expected")

    def test_anonimo_401_protegido(self):
        cells = self.run_with(Response(403))
        self.assertEqual(cell(cells, "fatura", "anon", "bola").verdict, "protected")

    def test_anonimo_le_objeto_vulneravel(self):
        cells = self.run_with(Response(403), anon=Response(200, OWNER_BODY))
        self.assertEqual(cell(cells, "fatura", "anon", "bola").verdict, "vulnerable")

    # --- falsos positivos que NÃO podem virar achado ---
    def test_200_access_denied_nao_e_achado(self):
        cells = self.run_with(Response(200, '{"error":"access denied"}'))
        self.assertEqual(cell(cells, "fatura", "outra", "bola").verdict, "protected")

    def test_200_pagina_de_login_nao_e_achado(self):
        cells = self.run_with(Response(200, "<html>Faça login para continuar</html>"))
        self.assertEqual(cell(cells, "fatura", "outra", "bola").verdict, "protected")

    def test_redirect_login_protegido(self):
        cells = self.run_with(Response(302, "", location="/login"))
        self.assertEqual(cell(cells, "fatura", "outra", "bola").verdict, "protected")

    def test_200_conteudo_proprio_distinto(self):
        cells = self.run_with(Response(200, '{"id":2002,"valor":10,"cliente":"outra"}'))
        self.assertEqual(cell(cells, "fatura", "outra", "bola").verdict, "protected")

    def test_endpoint_publico_esperado(self):
        data = json.loads(json.dumps(BASE))
        data["endpoints"][0]["public"] = True
        data["endpoints"][0].pop("owner_marker")
        cfg = validate_config(data)
        table = {("fatura", n): Response(200, '{"status":"ok"}')
                 for n in ("dono", "outra", "admin", "anon")}
        cells = run_matrix(cfg, fetch_from(table))
        self.assertEqual(cell(cells, "fatura", "outra", "bola").verdict, "expected")

    # --- falsos negativos que DEVEM ser achado ---
    def test_conteudo_volatil_nao_esconde_idor(self):
        dono = Response(200, '{"id":1001,"valor":99.9,"cliente":"cliente-dono",'
                             '"request_id":"aaa","timestamp":"2026-12-09T10:00:00Z"}')
        outra = Response(200, '{"id":1001,"valor":99.9,"cliente":"cliente-dono",'
                              '"request_id":"bbb","timestamp":"2026-12-09T10:00:05Z"}')
        cells = self.run_with(outra, dono=dono)
        self.assertEqual(cell(cells, "fatura", "outra", "bola").verdict, "vulnerable")

    def test_marcador_mesmo_com_corpo_diferente(self):
        cells = self.run_with(Response(200, '{"resumo":"cliente-dono","x":1,"y":2}'))
        self.assertEqual(cell(cells, "fatura", "outra", "bola").verdict, "vulnerable")

    def test_dono_sem_acesso_inconclusivo(self):
        cells = self.run_with(Response(401), dono=Response(401))
        self.assertEqual(cell(cells, "fatura", "outra", "bola").verdict, "inconclusive")

    def test_erro_de_rede(self):
        cells = self.run_with(Response(None, error="timeout"))
        self.assertEqual(cell(cells, "fatura", "outra", "bola").verdict, "error")

    def test_forbid_regex_tem_prioridade(self):
        data = json.loads(json.dumps(BASE))
        data["endpoints"][0]["forbid_regex"] = "sem acesso a este recurso"
        cfg = validate_config(data)
        table = {("fatura", "dono"): Response(200, OWNER_BODY),
                 ("fatura", "outra"): Response(200, "sem acesso a este recurso")}
        cells = run_matrix(cfg, fetch_from(table))
        self.assertEqual(cell(cells, "fatura", "outra", "bola").verdict, "protected")

    def test_allow_regex_tem_prioridade(self):
        data = json.loads(json.dumps(BASE))
        data["endpoints"][0]["allow_regex"] = '"valor"'
        cfg = validate_config(data)
        table = {("fatura", "dono"): Response(200, OWNER_BODY),
                 ("fatura", "outra"): Response(200, '{"valor":1}')}
        cells = run_matrix(cfg, fetch_from(table))
        self.assertEqual(cell(cells, "fatura", "outra", "bola").verdict, "vulnerable")


class BflaTest(unittest.TestCase):
    def run_with(self, outra, admin=None, anon=None):
        table = {("relatorios", "admin"): admin or Response(200, '{"total":42}'),
                 ("relatorios", "outra"): outra,
                 ("relatorios", "dono"): Response(403),
                 ("relatorios", "anon"): anon or Response(401)}
        return run_matrix(config(), fetch_from(table))

    def test_user_em_funcao_admin_vulneravel(self):
        cells = self.run_with(Response(200, '{"total":42}'))
        self.assertEqual(cell(cells, "relatorios", "outra", "bfla").verdict,
                         "vulnerable")

    def test_403_protegido_e_admin_esperado(self):
        cells = self.run_with(Response(403))
        self.assertEqual(cell(cells, "relatorios", "outra", "bfla").verdict, "protected")
        self.assertEqual(cell(cells, "relatorios", "admin", "bfla").verdict, "expected")

    def test_200_enforcement_nao_e_achado(self):
        cells = self.run_with(Response(200, '{"error":"unauthorized"}'))
        self.assertEqual(cell(cells, "relatorios", "outra", "bfla").verdict, "protected")

    def test_anonimo_em_funcao_admin(self):
        cells = self.run_with(Response(403), anon=Response(200, '{"total":42}'))
        self.assertEqual(cell(cells, "relatorios", "anon", "bfla").verdict, "vulnerable")


class BoplaTest(unittest.TestCase):
    def run_with(self, outra_body, dono_body=None):
        table = {("fatura", "dono"): Response(200, dono_body or OWNER_BODY),
                 ("fatura", "outra"): Response(200, outra_body)}
        return run_matrix(config(), fetch_from(table))

    def test_cpf_e_hash_expostos(self):
        cells = self.run_with('{"id":1001,"cpf":"123.456.789-00",'
                              '"password_hash":"$2b$12$abcdef"}')
        c = cell(cells, "fatura", "outra", "bopla")
        self.assertEqual(c.verdict, "vulnerable")
        self.assertIn("cpf", c.detail)
        self.assertNotIn("123.456.789-00", c.detail + c.evidence)

    def test_campo_aninhado(self):
        cells = self.run_with('{"usuario":{"contato":{"api_key":"segredo123"}}}')
        self.assertEqual(cell(cells, "fatura", "outra", "bopla").verdict, "vulnerable")

    def test_hash_para_o_proprio_dono_e_achado(self):
        cells = self.run_with('{"id":2002}',
                              dono_body='{"id":1001,"password_hash":"$2b$12$x"}')
        self.assertEqual(cell(cells, "fatura", "dono", "bopla").verdict, "vulnerable")

    def test_cpf_do_dono_para_si_nao_e_achado(self):
        cells = self.run_with('{"id":2002}',
                              dono_body='{"id":1001,"cpf":"123.456.789-00"}')
        self.assertEqual(cell(cells, "fatura", "dono", "bopla").verdict, "protected")

    def test_sem_campo_sensivel_protegido(self):
        cells = self.run_with('{"id":1001,"valor":99.9}')
        self.assertEqual(cell(cells, "fatura", "outra", "bopla").verdict, "protected")

    def test_campo_vazio_nao_conta(self):
        cells = self.run_with('{"id":1001,"cpf":"","token":null}')
        self.assertEqual(cell(cells, "fatura", "outra", "bopla").verdict, "protected")

    def test_corpo_nao_json_sem_achado(self):
        cells = self.run_with("<html>cpf password_hash</html>")
        self.assertEqual(cell(cells, "fatura", "outra", "bopla").verdict, "protected")


class ConfirmTest(unittest.TestCase):
    def test_achado_que_nao_repete_vira_inconclusivo(self):
        cfg = config()
        table = {("fatura", "dono"): Response(200, OWNER_BODY),
                 ("fatura", "outra"): Response(200, OWNER_BODY)}
        cells = run_matrix(cfg, fetch_from(table))
        self.assertEqual(cell(cells, "fatura", "outra", "bola").verdict, "vulnerable")
        # replay: agora a API nega (resposta transitória na 1ª vez)
        table[("fatura", "outra")] = Response(403)
        cells = confirm_findings(cfg, cells, fetch_from(table))
        self.assertEqual(cell(cells, "fatura", "outra", "bola").verdict, "inconclusive")

    def test_achado_confirmado_permanece(self):
        cfg = config()
        table = {("fatura", "dono"): Response(200, OWNER_BODY),
                 ("fatura", "outra"): Response(200, OWNER_BODY)}
        cells = confirm_findings(cfg, run_matrix(cfg, fetch_from(table)),
                                 fetch_from(table))
        c = cell(cells, "fatura", "outra", "bola")
        self.assertEqual(c.verdict, "vulnerable")
        self.assertIn("confirmado em replay", c.detail)


class ConfigTest(unittest.TestCase):
    def test_metodo_escrita_recusado(self):
        data = json.loads(json.dumps(BASE))
        data["endpoints"][0]["method"] = "DELETE"
        with self.assertRaises(ValueError):
            validate_config(data)

    def test_credencial_no_arquivo_recusada(self):
        data = json.loads(json.dumps(BASE))
        data["identities"][0]["headers_env"] = {"Authorization": "Bearer abc123"}
        with self.assertRaises(ValueError):
            validate_config(data)

    def test_limite_requisicoes(self):
        data = json.loads(json.dumps(BASE))
        data["max_requests"] = 3
        with self.assertRaises(ValueError):
            validate_config(data)

    def test_anonimo_com_header_recusado(self):
        data = json.loads(json.dumps(BASE))
        data["identities"][3]["headers_env"] = {"Authorization": "X_TOKEN"}
        with self.assertRaises(ValueError):
            validate_config(data)

    def test_check_desconhecida_recusada(self):
        data = json.loads(json.dumps(BASE))
        data["endpoints"][0]["checks"] = ["sqli"]
        with self.assertRaises(ValueError):
            validate_config(data)

    def test_regex_invalido_recusado(self):
        data = json.loads(json.dumps(BASE))
        data["endpoints"][0]["forbid_regex"] = "(["
        with self.assertRaises(ValueError):
            validate_config(data)

    def test_formato_legado_aceito(self):
        legacy = {"base_url": "https://api.exemplo.com",
                  "owner_headers_env": {"Authorization": "OWNER_TOKEN"},
                  "other_headers_env": {"Authorization": "OTHER_TOKEN"},
                  "endpoints": [{"name": "fatura",
                                 "url_template": "/api/invoices/{id}",
                                 "owner_id": "1", "other_id": "2"}]}
        cfg = validate_config(legacy)
        self.assertEqual([i.name for i in cfg.identities], ["dono", "outra-conta"])
        self.assertEqual(cfg.endpoints[0].owner_identity, "dono")


class RedactTest(unittest.TestCase):
    def test_redige_segredos_e_dados_pessoais(self):
        text = ('{"email":"a@b.com","cpf":"123.456.789-00",'
                '"token":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.assinatura123",'
                '"password":"segredo","cartao":"4111 1111 1111 1111"}')
        out = redact(text)
        for leaked in ("a@b.com", "123.456.789-00", "eyJhbGci", "segredo",
                       "4111"):
            self.assertNotIn(leaked, out)

    def test_similaridade_ignora_volatil(self):
        a = '{"id":1,"request_id":"x","timestamp":"2026-01-01T00:00:00Z"}'
        b = '{"id":1,"request_id":"y","timestamp":"2026-01-02T00:00:00Z"}'
        self.assertEqual(similarity(a, b), 1.0)

    def test_enforcement_detector(self):
        self.assertTrue(looks_like_enforcement(Response(200, "Access Denied")))
        self.assertTrue(looks_like_enforcement(Response(302, "", location="/login")))
        self.assertFalse(looks_like_enforcement(Response(200, '{"id":1}')))

    def test_find_sensitive_so_nomes(self):
        found = find_sensitive_fields('{"a":{"cpf":"123"}}', ["cpf"])
        self.assertEqual(found, ["cpf"])


if __name__ == "__main__":
    unittest.main()
