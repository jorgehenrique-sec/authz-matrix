"""Testes da camada de IA embutida e da UX (wizard/terminal/HTML)."""

import json
import os
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from authz_matrix.ai import (AIConfig, build_ai_report, explain,  # noqa: E402
                             llm_summary, prioritize)
from authz_matrix.core import Config, Identity  # noqa: E402
from authz_matrix.findings import Finding  # noqa: E402
from authz_matrix.report import to_html, to_json, to_markdown  # noqa: E402
from authz_matrix.ux import (Palette, answers_to_plan, banner,  # noqa: E402
                             grade_badge, progress_bar, render_dashboard,
                             run_wizard, severity_table)


def finding(check="sqli-erro", severity="critica", target="/p?id=1"):
    return Finding(module="injection", check=check, severity=severity,
                   title=f"{check} em {target}", target=target,
                   detail="detalhe", evidence="evidência redigida",
                   remediation="corrija")


class AIOfflineTest(unittest.TestCase):
    def test_explicacao_conhecida_e_prefixo(self):
        self.assertIn("SQL", explain("sqli-tempo")["titulo"])
        self.assertIn("BOLA", explain("bola")["titulo"])
        self.assertTrue(explain("cve-2021-41773")["correcao"])
        self.assertTrue(explain("check-desconhecido")["o_que_e"])

    def test_priorizacao_por_impacto(self):
        items = prioritize([finding("headers", "baixa", "/"),
                            finding("sqli-erro", "critica"),
                            finding("xss-refletido", "alta", "/s?q=1")])
        self.assertEqual(items[0]["check"], "sqli-erro")
        self.assertEqual(items[0]["prioridade"], 1)
        self.assertGreater(items[0]["score"], items[-1]["score"])
        self.assertIn("explicacao", items[0])

    def test_relatorio_offline_sem_chave(self):
        report = build_ai_report("F", findings=[finding()],
                                 base_url="https://api.exemplo.com",
                                 env={})
        self.assertIn("offline", report["fonte"])
        self.assertIn("Nota F", report["resumo_executivo"])
        self.assertEqual(report["contagem_severidade"]["critica"], 1)
        json.dumps(report)  # serializável

    def test_sem_achados_resumo_positivo(self):
        report = build_ai_report("A", findings=[], env={})
        self.assertIn("nenhum achado", report["resumo_executivo"])


class AILLMTest(unittest.TestCase):
    def test_config_do_ambiente(self):
        cfg = AIConfig.from_env({"OPENAI_API_KEY": "sk-teste"})
        self.assertEqual(cfg.provider, "openai")
        cfg = AIConfig.from_env({"ANTHROPIC_API_KEY": "sk-ant",
                                 "AUTHZ_MATRIX_AI_MODEL": "modelo-x"})
        self.assertEqual((cfg.provider, cfg.model),
                         ("anthropic", "modelo-x"))
        self.assertIsNone(AIConfig.from_env({}))

    def test_llm_openai_mock(self):
        seen = {}

        def transport(url, headers, payload):
            seen.update(url=url, headers=headers, payload=payload)
            return {"choices": [{"message": {"content": "Resumo da IA."}}]}

        report = build_ai_report(
            "D", findings=[finding()], base_url="https://api.exemplo.com",
            use_llm=True, env={"OPENAI_API_KEY": "sk-teste"},
            transport=transport)
        self.assertEqual(report["resumo_executivo"], "Resumo da IA.")
        self.assertIn("llm do usuário", report["fonte"])
        # evidência nunca é enviada ao LLM
        self.assertNotIn("evidência redigida",
                         json.dumps(seen["payload"]))

    def test_llm_anthropic_mock_e_fallback(self):
        cfg = AIConfig.from_env({"ANTHROPIC_API_KEY": "sk-ant"})
        text = llm_summary(
            cfg, "C", prioritize([finding()]),
            transport=lambda u, h, p: {
                "content": [{"type": "text", "text": "Resumo Anthropic."}]})
        self.assertEqual(text, "Resumo Anthropic.")

        def boom(url, headers, payload):
            raise OSError("rede fora")

        report = build_ai_report("C", findings=[finding()], use_llm=True,
                                 env={"OPENAI_API_KEY": "sk"},
                                 transport=boom)
        self.assertIn("fallback", report["fonte"])
        self.assertIn("Nota C", report["resumo_executivo"])

    def test_ai_sem_chave_avisa_e_usa_offline(self):
        report = build_ai_report("B", findings=[finding()], use_llm=True,
                                 env={})
        self.assertIn("nenhuma chave", report["fonte"])


class UXTest(unittest.TestCase):
    def test_no_color_sem_ansi(self):
        palette = Palette(enabled=False)
        out = render_dashboard("https://api.exemplo.com", "F",
                               prioritize([finding()]),
                               resumo="resumo", palette=palette)
        self.assertNotIn("\033[", out)
        self.assertIn("NOTA:  F", out)
        self.assertIn("CRÍTICA", out)

    def test_com_cor_tem_ansi(self):
        palette = Palette(enabled=True)
        self.assertIn("\033[", banner(palette))
        self.assertIn("\033[", grade_badge("A", palette))
        self.assertIn("\033[", severity_table(prioritize([finding()]),
                                              palette))
        self.assertIn("50%", progress_bar(1, 2, palette=palette))

    def test_wizard_respostas_para_plano(self):
        plan = answers_to_plan({
            "target": "https://api.exemplo.com/busca?q=teste",
            "authorized": "sim", "mode": "completo"})
        self.assertIn("hunter", plan["modules"])
        self.assertIsNone(plan["config"])
        plan = answers_to_plan({
            "target": "https://api.exemplo.com", "authorized": "sim",
            "mode": "autorizacao", "endpoint": "/api/faturas/{id}",
            "owner_id": "42"})
        self.assertEqual(plan["config"]["endpoints"][0]["owner_id"], "42")
        self.assertIn("authz", plan["modules"])

    def test_wizard_recusa_sem_autorizacao(self):
        with self.assertRaises(ValueError):
            answers_to_plan({"target": "https://api.exemplo.com",
                             "authorized": "não", "mode": "rapido"})

    def test_wizard_interativo_scriptado(self):
        answers = iter(["https://api.exemplo.com", "sim", "rapido", ""])
        plan = run_wizard(input_fn=lambda prompt: next(answers),
                          output_fn=lambda *a: None,
                          palette=Palette(enabled=False))
        self.assertEqual(plan["modules"], ["surface", "cve"])


class ReportAITest(unittest.TestCase):
    def setUp(self):
        self.config = Config(
            base_url="https://api.exemplo.com",
            identities=[Identity("dono"), Identity("outra")], endpoints=[])
        self.ai = build_ai_report("F", findings=[finding()],
                                  base_url=self.config.base_url, env={})

    def test_markdown_e_json_com_ia(self):
        md = to_markdown(self.config, [], findings=[finding()], ai=self.ai)
        self.assertIn("Análise da IA embutida", md)
        self.assertIn("Ordem de correção", md)
        doc = json.loads(to_json(self.config, [], findings=[finding()],
                                 ai=self.ai))
        self.assertEqual(doc["ai"]["prioridades"][0]["check"], "sqli-erro")

    def test_html_premium(self):
        html = to_html(self.config, [], findings=[finding()], ai=self.ai)
        for marker in ("dashboard", "Por severidade", "Por módulo",
                       "Achados da suíte", "data-severity=\"critica\"",
                       "data-filter", "@media print",
                       "Análise da IA embutida"):
            self.assertIn(marker, html)
        self.assertNotIn("cdn", html.lower())


if __name__ == "__main__":
    unittest.main()
