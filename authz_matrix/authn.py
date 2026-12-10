"""Autenticação e sessão — OWASP WSTG-ATHN/SESS, sem brute force.

Checks (técnicas consagradas, reimplementadas do zero):

- **Cookie de sessão fraco**: nome de sessão sem HttpOnly/SameSite/
  Secure, valor curto/previsível, validade longa demais.
- **Entropia de sessão** (ideia do Burp Sequencer, versão leve nossa):
  coleta poucos IDs (teto 5) e estima comprimento/charset/sequência —
  ID curto ou sequencial é adivinhável.
- **Session fixation** (WSTG-SESS-03): ID pré-login que continua válido
  após autenticar. Com credencial de teste declarada (variáveis de
  ambiente) a prova é completa; sem ela, só a sonda de ID pré-fixado
  aceito pelo servidor (provável).
- **Enumeração de usuário** (WSTG-IDNT-04/ATHN): usuário válido ×
  inexistente com senha errada — diferença de mensagem/status/tempo
  revela contas. São **2 tentativas** no total (1 por lado), nunca
  lista de senhas. Vale também para o fluxo de reset, se declarado.
- **MFA ausente em fluxo sensível** (WSTG-ATHN-11): rota sensível
  declarada que responde 200 sem nenhum marcador de segundo fator;
  página de login sem menção a MFA vira apenas info (MFA pode vir
  depois da senha — não afirmamos o que não vimos).
- **Login sem HTTPS / autocomplete**: formulário de senha servido em
  HTTP (fora de loopback) e campo sem ``autocomplete`` adequado.

Credenciais só por variável de ambiente (nome na config, valor nunca
no arquivo nem no relatório). Nada de brute force, credential
stuffing ou bypass de OTP: isso é fora do escopo seguro da suíte.
"""

from __future__ import annotations

import math
import os
import re
import secrets
import urllib.parse
from collections import Counter
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
from typing import Callable, Dict, List, Optional

from .core import Response, redact, similarity
from .findings import Finding

Fetch = Callable[..., Response]

MAX_SESSION_SAMPLES = 5
LOGIN_PATHS = ("/login", "/entrar", "/auth/login", "/signin")
MFA_MARKERS = ("mfa", "2fa", "totp", "otp", "autenticador",
               "dois fatores", "two-factor", "two factor",
               "codigo de verificacao", "código de verificação",
               "webauthn", "passkey")
_SESSION_NAME = re.compile(r"sess|session|sid|auth|token|jwt|login", re.I)
_ENUM_LEAKS = (
    re.compile(r"usu[aá]rio n[aã]o (encontrado|existe|cadastrado)", re.I),
    re.compile(r"e-?mail n[aã]o (encontrado|cadastrado)", re.I),
    re.compile(r"user(name)? (not found|does not exist)", re.I),
    re.compile(r"conta n[aã]o (encontrada|existe)", re.I),
    re.compile(r"senha (incorreta|inv[aá]lida|errada)", re.I),
    re.compile(r"(incorrect|wrong|invalid) password", re.I),
)
_LOOPBACK = {"127.0.0.1", "localhost", "::1"}


def parse_cookies(resp: Response) -> List[Dict[str, str]]:
    """Set-Cookie -> [{name, value, attrs(lower)}]. Valores não vão ao
    relatório; aqui só servem para medir força."""
    cookies = []
    for raw in (resp.headers or {}).get("set-cookie-list", []) or []:
        parts = [p.strip() for p in str(raw).split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name, _, value = parts[0].partition("=")
        attrs = {}
        for part in parts[1:]:
            key, _, val = part.partition("=")
            attrs[key.strip().lower()] = val.strip()
        cookies.append({"name": name.strip(), "value": value.strip(),
                        "attrs": attrs})
    return cookies


def session_cookies(resp: Response) -> List[Dict[str, str]]:
    return [c for c in parse_cookies(resp)
            if _SESSION_NAME.search(c["name"])]


def estimate_entropy_bits(value: str) -> float:
    """Estimativa grosseira: comprimento × log2(charset observado).

    Não prova aleatoriedade (isso pede amostra grande); serve para
    flagrar ID curto/sequencial, que é o erro comum."""
    if not value:
        return 0.0
    charset = len(set(value))
    if value.isdigit():
        charset = 10
    elif re.fullmatch(r"[0-9a-fA-F]+", value):
        charset = 16
    elif re.fullmatch(r"[A-Za-z0-9+/=_-]+", value):
        charset = 64
    return round(len(value) * math.log2(max(charset, 2)), 1)


def _is_sequential(values: List[str]) -> bool:
    nums = []
    for value in values:
        digits = re.sub(r"\D", "", value)
        if digits:
            nums.append(int(digits[-12:]))
    if len(nums) < 3:
        return False
    diffs = [b - a for a, b in zip(nums, nums[1:])]
    return all(0 < d <= 5 for d in diffs)


class AuthnScanner:
    def __init__(self, base_url: str, fetch: Fetch,
                 config: Optional[dict] = None,
                 env: Optional[dict] = None):
        self.base_url = base_url.rstrip("/")
        self.fetch = fetch
        self.config = config or {}
        self.env = os.environ if env is None else env
        self.skipped: List[str] = []
        parsed = urllib.parse.urlparse(self.base_url)
        self.is_https = parsed.scheme == "https"
        self.is_loopback = (parsed.hostname or "") in _LOOPBACK

    # -- cookie de sessão ---------------------------------------------------
    def check_session_cookie(self, path: str,
                             resp: Response) -> List[Finding]:
        findings = []
        for cookie in session_cookies(resp):
            missing = []
            if "httponly" not in cookie["attrs"]:
                missing.append("HttpOnly")
            if "samesite" not in cookie["attrs"]:
                missing.append("SameSite")
            if self.is_https and "secure" not in cookie["attrs"]:
                missing.append("Secure")
            if missing:
                findings.append(Finding(
                    "authn", "sessao-cookie-fraco",
                    "alta" if "HttpOnly" in missing else "media",
                    f"Cookie de sessão {cookie['name']} sem "
                    f"{'/'.join(missing)} em {path}",
                    path,
                    "Cookie de sessão sem as proteções básicas: sem "
                    "HttpOnly um XSS lê a sessão; sem SameSite facilita "
                    "CSRF; sem Secure vaza em HTTP (WSTG-SESS-02).",
                    evidence=redact(f"{cookie['name']}=…; "
                                    + "; ".join(cookie["attrs"])),
                    remediation="Set-Cookie com HttpOnly; Secure; "
                                "SameSite=Lax (ou Strict) e prefixo "
                                "__Host- quando possível."))
            bits = estimate_entropy_bits(cookie["value"])
            if bits < 64:
                findings.append(Finding(
                    "authn", "sessao-baixa-entropia", "media",
                    f"ID de sessão curto/previsível ({cookie['name']}, "
                    f"~{bits:.0f} bits estimados) em {path}",
                    path,
                    "ID de sessão com pouca entropia estimada "
                    "(comprimento/charset): adivinhável por enumeração "
                    "(WSTG-SESS-01). Estimativa leve, confirme com "
                    "amostra maior.",
                    remediation="IDs opacos com pelo menos 128 bits de "
                                "aleatoriedade criptográfica.",
                    confidence="provavel"))
            max_age = cookie["attrs"].get("max-age", "")
            long_lived = max_age.isdigit() and int(max_age) > 30 * 86400
            expires = cookie["attrs"].get("expires", "")
            if expires and not long_lived:
                try:
                    when = parsedate_to_datetime(expires)
                    if when and (when - datetime.now(timezone.utc)).days > 30:
                        long_lived = True
                except (TypeError, ValueError):
                    pass
            if long_lived:
                findings.append(Finding(
                    "authn", "sessao-longa-demais", "baixa",
                    f"Cookie de sessão {cookie['name']} válido por "
                    f"mais de 30 dias em {path}",
                    path,
                    "Sessão longa demais amplia a janela de um roubo de "
                    "cookie (WSTG-SESS-07).",
                    remediation="Validade curta com renovação por "
                                "atividade e invalidação no logout."))
        return findings

    def check_entropy_samples(self, path: str) -> List[Finding]:
        """Coleta até 5 IDs novos e procura padrão sequencial."""
        values: List[str] = []
        for _ in range(MAX_SESSION_SAMPLES):
            resp = self.fetch(self.base_url + path, "GET", headers={})
            for cookie in session_cookies(resp):
                values.append(cookie["value"])
                break
        unique = list(dict.fromkeys(values))
        if len(unique) >= 3 and _is_sequential(unique):
            return [Finding(
                "authn", "sessao-sequencial", "alta",
                f"IDs de sessão sequenciais em {path}",
                path,
                f"{len(unique)} IDs coletados crescem em passos "
                "pequenos: sessão de outro usuário é adivinhável "
                "(WSTG-SESS-01).",
                remediation="IDs aleatórios criptográficos, nunca "
                            "contador/timestamp.")]
        return []

    # -- login: formulário, HTTPS, MFA --------------------------------------
    def check_login_page(self, path: str,
                         resp: Response) -> List[Finding]:
        findings = []
        body = resp.body or ""
        has_password = bool(re.search(
            r"<input[^>]+type\s*=\s*[\"']password[\"']", body, re.I))
        if not has_password:
            return findings
        if not self.is_https and not self.is_loopback:
            findings.append(Finding(
                "authn", "login-sem-https", "alta",
                f"Formulário de login servido sem HTTPS em {path}",
                path,
                "Senha trafega em texto claro e a página pode ser "
                "alterada em trânsito (WSTG-ATHN-01).",
                remediation="HTTPS em tudo, HSTS e redirect de HTTP."))
        for tag in re.findall(r"<input[^>]+type\s*=\s*[\"']password[\"'][^>]*>",
                              body, re.I):
            if "autocomplete" not in tag.lower():
                findings.append(Finding(
                    "authn", "login-autocomplete", "baixa",
                    f"Campo de senha sem autocomplete em {path}",
                    path,
                    "Sem autocomplete=current-password o gerenciador de "
                    "senhas trabalha pior e o usuário reutiliza senha "
                    "fraca (WSTG-ATHN-07).",
                    remediation='autocomplete="current-password" no '
                                "login e \"new-password\" no cadastro."))
                break
        lowered = body.lower()
        if not any(marker in lowered for marker in MFA_MARKERS):
            findings.append(Finding(
                "authn", "mfa-nao-detectado", "info",
                f"Nenhum marcador de MFA na página de login {path}",
                path,
                "A página não menciona segundo fator. MFA pode aparecer "
                "depois da senha — confirme o fluxo completo; se não "
                "existir, conta roubada entra direto (WSTG-ATHN-11).",
                remediation="MFA (TOTP/WebAuthn) ao menos para contas "
                            "privilegiadas e fluxos sensíveis.",
                confidence="provavel"))
        return findings

    def check_sensitive_paths(self, paths: List[str]) -> List[Finding]:
        findings = []
        for path in paths[:10]:
            if not str(path).startswith("/"):
                continue
            resp = self.fetch(self.base_url + path, "GET")
            body = (resp.body or "").lower()
            if resp.status == 200 and not any(
                    marker in body for marker in MFA_MARKERS):
                findings.append(Finding(
                    "authn", "mfa-ausente-fluxo-sensivel", "media",
                    f"Fluxo sensível {path} responde sem segundo fator",
                    path,
                    "Rota sensível declarada respondeu 200 sem nenhum "
                    "marcador de MFA/step-up: sessão roubada opera "
                    "direto (WSTG-ATHN-11).",
                    remediation="Step-up (MFA) em transferência, troca "
                                "de e-mail/senha e ações administrativas.",
                    confidence="provavel"))
        return findings

    # -- enumeração (login/reset): 2 tentativas, sem brute force -----------
    def _differential(self, flow: dict, kind: str) -> List[Finding]:
        path = str(flow.get("path") or "")
        user_field = str(flow.get("user_field") or "usuario")
        pass_field = str(flow.get("pass_field") or "senha")
        valid_user = self.env.get(str(flow.get("valid_user_env") or ""), "") \
            or str(flow.get("valid_user") or "")
        if not path.startswith("/") or not valid_user:
            self.skipped.append(
                f"authn.{kind}: declare path e valid_user_env para "
                "testar enumeração (2 tentativas, sem brute force)")
            return []
        wrong = "amx-senha-errada-" + secrets.token_hex(3)
        invalid_user = "amx-inexistente-" + secrets.token_hex(4)
        data_valid = {user_field: valid_user}
        data_invalid = {user_field: invalid_user}
        if kind == "login":
            data_valid[pass_field] = wrong
            data_invalid[pass_field] = wrong
        resp_valid = self.fetch(self.base_url + path, "POST",
                                data=data_valid, headers={})
        resp_invalid = self.fetch(self.base_url + path, "POST",
                                  data=data_invalid, headers={})
        body_valid, body_invalid = resp_valid.body or "", resp_invalid.body or ""
        leak_valid = any(rx.search(body_valid) for rx in _ENUM_LEAKS)
        leak_invalid = any(rx.search(body_invalid) for rx in _ENUM_LEAKS)
        sim = similarity(body_valid, body_invalid)
        timing = abs((resp_valid.elapsed or 0) - (resp_invalid.elapsed or 0))
        reasons = []
        if resp_valid.status != resp_invalid.status:
            reasons.append(f"status {resp_valid.status} × "
                           f"{resp_invalid.status}")
        if leak_valid != leak_invalid or (
                leak_valid and sim < 0.85):
            reasons.append("mensagem de erro diferente para conta "
                           "existente × inexistente")
        elif sim < 0.6 and body_valid and body_invalid:
            reasons.append(f"respostas muito diferentes "
                           f"(similaridade {sim:.2f})")
        if timing >= 0.8:
            reasons.append(f"tempo de resposta difere {timing:.1f}s "
                           "(hash de senha só roda para conta real)")
        if not reasons:
            return []
        return [Finding(
            "authn", "enumeracao-usuario", "media",
            f"Enumeração de usuário no fluxo de {kind} ({path})",
            path,
            "Usuário válido × inexistente se distinguem por: "
            + "; ".join(reasons)
            + ". Atacante confirma contas antes de atacar a senha "
              "(WSTG-IDNT-04). Teste com 2 tentativas, sem brute force.",
            evidence=redact(f"status {resp_valid.status}/"
                            f"{resp_invalid.status}, similaridade "
                            f"{sim:.2f}, Δtempo {timing:.2f}s"),
            remediation="Mesma mensagem, status e tempo para conta "
                        "existente ou não (hash dummy no caminho "
                        "inexistente).")]

    # -- session fixation -----------------------------------------------------
    def check_fixation(self, login: dict) -> List[Finding]:
        path = str(login.get("path") or "")
        page_path = str(login.get("page_path") or path)
        cookie_name = str(self.config.get("session_cookie") or "")
        if not path.startswith("/"):
            return []
        preset = "amxfixo" + secrets.token_hex(6)
        # Sonda 1: servidor aceita/devolve ID pré-fixado pelo cliente?
        probe_headers = {"Cookie": f"{cookie_name or 'sessao'}={preset}"}
        probe = self.fetch(self.base_url + page_path, "GET",
                           headers=probe_headers)
        echoed = any(c["value"] == preset for c in parse_cookies(probe))
        user = self.env.get(str(login.get("user_env") or ""), "")
        password = self.env.get(str(login.get("pass_env") or ""), "")
        if not (user and password):
            if echoed:
                return [Finding(
                    "authn", "sessao-fixacao", "media",
                    f"Servidor aceita ID de sessão pré-fixado em "
                    f"{page_path}",
                    page_path,
                    "O ID enviado pelo cliente foi devolvido como "
                    "sessão: se ele sobreviver ao login, é session "
                    "fixation (WSTG-SESS-03). Declare user_env/pass_env "
                    "de uma conta de teste para a prova completa.",
                    remediation="Gere um ID novo no login e rejeite IDs "
                                "que o servidor não emitiu.",
                    confidence="provavel")]
            self.skipped.append(
                "authn.fixacao: declare user_env/pass_env (conta de "
                "teste) para provar rotação de sessão no login")
            return []
        user_field = str(login.get("user_field") or "usuario")
        pass_field = str(login.get("pass_field") or "senha")
        resp = self.fetch(self.base_url + path, "POST",
                          data={user_field: user, pass_field: password},
                          headers=probe_headers)
        marker = str(login.get("success_marker") or "")
        success = resp.status in (200, 201, 302, 303) and (
            not marker or marker in (resp.body or "")
            or marker in (resp.location_full or ""))
        if not success:
            self.skipped.append(
                "authn.fixacao: login de teste não confirmou sucesso; "
                "verifique credenciais de teste/success_marker")
            return []
        rotated = [c for c in session_cookies(resp)
                   if c["value"] and c["value"] != preset]
        kept = any(c["value"] == preset for c in parse_cookies(resp))
        if kept or not rotated:
            return [Finding(
                "authn", "sessao-fixacao", "alta",
                f"Session fixation: ID não rotaciona no login ({path})",
                path,
                "O ID pré-fixado pelo cliente continuou sendo a sessão "
                "após autenticar: atacante fixa o ID na vítima e "
                "depois usa a mesma sessão (WSTG-SESS-03, CWE-384).",
                remediation="Rotacione o ID de sessão em toda mudança "
                            "de privilégio (login, MFA, troca de senha) "
                            "e invalide o antigo.")]
        return []

    # -- orquestração ---------------------------------------------------------
    def run(self) -> List[Finding]:
        findings: List[Finding] = []
        login_cfg = self.config.get("login") or {}
        paths = list(self.config.get("session_paths") or [])
        if login_cfg.get("page_path"):
            paths.append(str(login_cfg["page_path"]))
        if not paths:
            paths = list(LOGIN_PATHS)
        seen_login = False
        for path in dict.fromkeys(paths):
            if not str(path).startswith("/"):
                continue
            resp = self.fetch(self.base_url + path, "GET", headers={})
            if resp.status is None or resp.status >= 500:
                continue
            findings.extend(self.check_session_cookie(path, resp))
            page_findings = self.check_login_page(path, resp)
            if page_findings or re.search(
                    r"type\s*=\s*[\"']password[\"']", resp.body or "", re.I):
                seen_login = True
                findings.extend(page_findings)
                findings.extend(self.check_entropy_samples(path))
                break  # uma página de login basta
        if not seen_login and not login_cfg:
            self.skipped.append(
                "authn: nenhuma página de login encontrada nos caminhos "
                "comuns; declare authn.login na config")
        findings.extend(self.check_sensitive_paths(
            list(self.config.get("sensitive_paths") or [])))
        if login_cfg:
            findings.extend(self._differential(login_cfg, "login"))
            findings.extend(self.check_fixation(login_cfg))
        reset_cfg = self.config.get("reset") or {}
        if reset_cfg:
            findings.extend(self._differential(reset_cfg, "reset"))
        # Dedupe por chave mantendo o primeiro.
        seen, out = set(), []
        for finding in findings:
            if finding.key not in seen:
                seen.add(finding.key)
                out.append(finding)
        return out
