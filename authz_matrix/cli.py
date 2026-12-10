"""Linha de comando: authz-matrix — suíte de pentest autorizado.

Módulos: authz (matriz BOLA/BFLA/BOPLA), surface, recon (portas/banner),
injection (XSS/SQLi/SSTI/traversal/redirect/SSRF/CMDi/CRLF), fuzz
(conteúdo e parâmetros) e cve (base local, verificação segura).

Exit codes (pensados para CI):
  0  nenhuma célula vulnerável (e nenhuma regressão, se houver baseline)
  1  há célula vulnerável ou regressão contra o baseline
  2  erro de uso/configuração ou falta do --authorized
"""

from __future__ import annotations

import argparse
import getpass
import json
import threading
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional

from . import __version__
from .baseline import (baseline_document_suite, diff_against, diff_findings,
                       load_baseline, load_baseline_findings)
from .advanced import AdvancedScanner
from .authn import AuthnScanner
from .websocket import WebSocketScanner
from .mcp import McpScanner
from .xss import XssScanner
from .discovery import crawl
from .edge import BackoffPolicy, check_cache_poisoning, detect_waf
from .evasion import check_vhosts, check_waf_evasion
from .origin import find_origin
from .templates import load_templates, run_templates
from .completions import completion_script
from .cve import (KEV_URL, apply_kev, fingerprints_from_headers,
                  load_db, match_cves)
from .sarif import to_sarif
from .fuzz import discover_content, fuzz_parameters, load_wordlist
from .injection import Injector
from .recon import parse_ports, recon_findings, run_nmap, scan_host
from .checks import confirm_findings, run_matrix
from .core import (BODY_LIMIT, Config, Endpoint, Identity, Response,
                   validate_config)
from .openapi import base_url_from_openapi, endpoints_from_openapi
from .ai import build_ai_report
from .hunter import Hunter
from .scope import (LEGAL_NOTICE, MAX_RPS_HARD, audit, load_scope,
                    scope_template, sign_scope)
from .report import grade_suite, to_html, to_json, to_markdown
from .surface import run_surface
from .ux import Palette, Progress, banner, render_dashboard, run_wizard

USER_AGENT = "authz-matrix (+https://github.com/jorgehenrique-sec/authz-matrix)"
MAX_TIMEOUT = 30.0
MIN_DELAY = 0.05


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="authz-matrix",
        description="Suíte de pentest autorizado: matriz de autorização "
                    "(BOLA/BFLA/BOPLA), recon de portas, injeção, fuzzing, "
                    "CVEs e superfície. Só em alvos próprios/autorizados.")
    p.add_argument("--config", help="arquivo JSON de configuração")
    p.add_argument("--from-openapi", metavar="SPEC",
                   help="gera a configuração a partir de um OpenAPI 3 em JSON "
                        "e imprime (combine com --owner-id/--base-url)")
    p.add_argument("--owner-id", default="",
                   help="id do objeto do dono ao gerar do OpenAPI")
    p.add_argument("--base-url", default="",
                   help="base_url ao gerar do OpenAPI (senão usa servers[0])")
    p.add_argument("--authorized", action="store_true",
                   help="obrigatório para testar: confirma que a API é sua ou "
                        "que você tem autorização expressa")
    p.add_argument("-o", "--output", help="escreve o relatório Markdown neste arquivo")
    p.add_argument("--html", dest="html_out", metavar="ARQ",
                   help="escreve o relatório HTML neste arquivo")
    p.add_argument("--json", dest="json_out", metavar="ARQ",
                   help="escreve o relatório JSON neste arquivo")
    p.add_argument("--sarif", dest="sarif_out", metavar="ARQ",
                   help="escreve SARIF 2.1.0 (GitHub Code Scanning)")
    p.add_argument("--workers", type=int, default=5,
                   help="paralelismo do fuzzing (padrão 5, teto 20); "
                        "o teto de req/s do escopo continua valendo")
    p.add_argument("--no-cache", action="store_true",
                   help="desliga o cache de respostas GET idênticas")
    p.add_argument("--kev-file", default="", metavar="ARQ",
                   help="JSON do catálogo CISA KEV para marcar CVEs com "
                        "exploração ativa conhecida")
    p.add_argument("--baseline-out", metavar="ARQ",
                   help="grava o baseline desta execução para diffs futuros")
    p.add_argument("--baseline", metavar="ARQ",
                   help="compara com um baseline anterior (regressão = exit 1)")
    p.add_argument("--only-regressions", action="store_true",
                   help="com --baseline: exit 1 só se houver regressão nova")
    p.add_argument("--no-surface", action="store_true",
                   help="desliga as checagens de superfície web/nuvem/API "
                        "(headers, CORS, JWT, exposição, TLS...)")
    p.add_argument("--confirm", action="store_true",
                   help="reexecuta cada achado uma vez para confirmar "
                        "(replay anti falso positivo)")
    p.add_argument("--timeout", type=float, default=8.0,
                   help="timeout por requisição em segundos (padrão 8, máximo 30)")
    p.add_argument("--delay", type=float, default=0.2,
                   help="pausa entre requisições em segundos (padrão 0.2, mínimo 0.05)")
    p.add_argument("--modules", default="",
                   help="módulos separados por vírgula: authz,authn,xss,websocket,mcp,"
                        "surface,crawl,recon,injection,fuzz,cve,hunter,"
                        "advanced,templates,edge,origin,evasion ou 'all' "
                        "(padrão: authz,surface; "
                        "ou o campo modules da config)")
    p.add_argument("--target", default="",
                   help="URL alvo para rodar sem --config "
                        "(recon/injection/fuzz/cve/surface)")
    p.add_argument("--ports", default="",
                   help="portas do recon: '22,80,8000-8010' ou 'top'")
    p.add_argument("--use-nmap", action="store_true",
                   help="usa o nmap do sistema no recon (se instalado)")
    p.add_argument("--cve-db", default="",
                   help="arquivo JSON próprio de CVEs (padrão: base embutida)")
    p.add_argument("--wordlist", default="",
                   help="wordlist própria para descoberta de conteúdo")
    p.add_argument("--templates", default="", metavar="ARQ|DIR",
                   help="templates JSON próprios (arquivo ou diretório); "
                        "padrão: embutidos")
    p.add_argument("--template-tags", default="",
                   help="filtra templates por tags, ex.: exposicao,api")
    p.add_argument("--crawl-depth", type=int, default=2,
                   help="profundidade do crawler (padrão 2, teto 3)")
    p.add_argument("--crawl-pages", type=int, default=50,
                   help="páginas do crawler (padrão 50, teto 200)")
    p.add_argument("--ssrf-allow", action="append", default=[],
                   metavar="URL|MARCADOR",
                   help="destino controlado p/ teste SSRF, ex.: "
                        "'https://meu-servidor/marcador|AMX-OK' (repetível)")
    p.add_argument("--wizard", action="store_true",
                   help="modo guiado: perguntas simples no terminal, "
                        "sem arquivo de configuração")
    p.add_argument("--ai", action="store_true",
                   help="resumo executivo via LLM com a SUA chave "
                        "(OPENAI_API_KEY ou ANTHROPIC_API_KEY no ambiente); "
                        "sem a flag, a IA embutida roda 100%% offline")
    p.add_argument("--no-ai", action="store_true",
                   help="desliga a camada de IA (explicações/priorização)")
    p.add_argument("--format", choices=("auto", "terminal", "markdown"),
                   default="auto",
                   help="saída no terminal: dashboard bonito (terminal), "
                        "Markdown cru, ou auto (dashboard se for TTY)")
    p.add_argument("--scope", metavar="ARQ",
                   help="arquivo de escopo declarado (alvos permitidos, "
                        "validade, tetos); alvo fora do escopo é recusado")
    p.add_argument("--init-scope", metavar="ARQ",
                   help="grava um modelo de arquivo de escopo e sai")
    p.add_argument("--sign-scope", metavar="ARQ",
                   help="grava o checksum de integridade no arquivo de "
                        "escopo e sai")
    p.add_argument("--aggressive", action="store_true",
                   help="habilita checks com efeito colateral (reuso, "
                        "race) em alvos declarados; padrão é modo seguro")
    p.add_argument("--yes", action="store_true",
                   help="pula a confirmação interativa de escopo (CI)")
    p.add_argument("--audit-log", metavar="ARQ", default="",
                   help="log de auditoria local JSONL "
                        "(padrão: ~/.authz-matrix/audit.log)")
    p.add_argument("--no-audit-log", action="store_true",
                   help="desliga o log de auditoria (não recomendado)")
    p.add_argument("--no-color", action="store_true",
                   help="sem cores ANSI (também respeita NO_COLOR)")
    p.add_argument("-V", "--version", action="version",
                   version=f"authz-matrix {__version__}")
    return p


def resolve_headers(identity: Identity) -> Dict[str, str]:
    headers = {}
    for header, env_name in identity.headers_env.items():
        value = os.environ.get(env_name)
        if not value:
            raise ValueError(f"variável de ambiente {env_name} não definida "
                             f"(identidade {identity.name}, header {header})")
        headers[header] = value
    return headers


class _NoCrossHostRedirect(urllib.request.HTTPRedirectHandler):
    """Não segue redirect para outro host; devolve o 3xx para classificação."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        old = urllib.parse.urlparse(req.full_url)
        new = urllib.parse.urlparse(newurl)
        if (old.scheme, old.netloc) != (new.scheme, new.netloc):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


_OPENER = urllib.request.build_opener(_NoCrossHostRedirect)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Não segue redirect nenhum: a suíte precisa ver o 3xx cru
    (open redirect, CRLF, descoberta de conteúdo)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER_NO_REDIRECT = urllib.request.build_opener(_NoRedirect)


def _location_path(headers) -> str:
    location = headers.get("Location", "") if headers else ""
    if not location:
        return ""
    parsed = urllib.parse.urlparse(location)
    return parsed.path or "/"


def _headers_dict(headers) -> Dict[str, object]:
    out: Dict[str, object] = {}
    cookies = []
    if headers:
        for name, value in headers.items():
            if name.lower() == "set-cookie":
                cookies.append(value)
            out[name.lower()] = value
    if cookies:
        out["set-cookie-list"] = cookies
    return out


def fetch(url: str, method: str, headers: Dict[str, str],
          timeout: float, data: Optional[Dict[str, str]] = None,
          follow_redirects: bool = True,
          raw_body: Optional[str] = None,
          content_type: Optional[str] = None) -> Response:
    body_bytes = None
    extra = {}
    if raw_body is not None:
        body_bytes = raw_body.encode()
        extra["Content-Type"] = content_type or "application/json"
    elif data is not None:
        body_bytes = urllib.parse.urlencode(data).encode()
        extra["Content-Type"] = "application/x-www-form-urlencoded"
    request = urllib.request.Request(url, method=method, data=body_bytes,
                                     headers={
        "User-Agent": USER_AGENT, "Accept": "application/json, text/plain, */*",
        **extra, **headers})
    started = time.monotonic()
    try:
        opener = _OPENER if follow_redirects else _OPENER_NO_REDIRECT
        with opener.open(request, timeout=timeout) as resp:
            body = resp.read(BODY_LIMIT).decode("utf-8", errors="replace")
            return Response(status=resp.status, body=body,
                            location=_location_path(resp.headers),
                            headers=_headers_dict(resp.headers),
                            elapsed=time.monotonic() - started,
                            location_full=resp.headers.get("Location", ""))
    except urllib.error.HTTPError as exc:
        try:
            body = exc.read(BODY_LIMIT).decode("utf-8", errors="replace")
        except Exception:
            body = ""
        return Response(status=exc.code, body=body,
                        location=_location_path(exc.headers),
                        headers=_headers_dict(exc.headers),
                        elapsed=time.monotonic() - started,
                        location_full=(exc.headers.get("Location", "")
                                       if exc.headers else ""))
    except Exception as exc:  # rede, DNS, TLS, timeout
        return Response(status=None, error=str(exc),
                        elapsed=time.monotonic() - started)


def make_fetch(config: Config, timeout: float, delay: float):
    resolved = {i.name: resolve_headers(i) for i in config.identities}
    state = {"count": 0}

    def _fetch(endpoint: Endpoint, identity: Identity) -> Response:
        state["count"] += 1
        if state["count"] > config.max_requests:
            return Response(status=None,
                            error="limite anti-abuso de requisições atingido")
        if state["count"] > 1 and delay > 0:
            time.sleep(delay)
        return fetch(config.base_url + endpoint.url(), endpoint.method,
                     resolved[identity.name], timeout)

    return _fetch


def _load_config(path: str) -> Config:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, dict) and isinstance(data.get("openapi"), dict):
        spec_cfg = data.pop("openapi")
        spec = json.loads(Path(spec_cfg["file"]).read_text(encoding="utf-8"))
        generated = endpoints_from_openapi(
            spec,
            owner_id=str(spec_cfg.get("owner_id", "")),
            owner_identity=str(spec_cfg.get("owner_identity", "")),
            param_values=spec_cfg.get("param_values") or {})
        data.setdefault("base_url", base_url_from_openapi(spec))
        data["endpoints"] = generated + list(data.get("endpoints") or [])
    return validate_config(data)


def _print_openapi_config(args) -> int:
    spec = json.loads(Path(args.from_openapi).read_text(encoding="utf-8"))
    endpoints = endpoints_from_openapi(spec, owner_id=args.owner_id,
                                       owner_identity="dono")
    doc = {
        "base_url": args.base_url or base_url_from_openapi(spec)
                    or "https://api.exemplo.com",
        "identities": [
            {"name": "dono", "role": "user",
             "headers_env": {"Authorization": "OWNER_TOKEN"}},
            {"name": "outra-conta", "role": "user",
             "headers_env": {"Authorization": "OTHER_TOKEN"}},
            {"name": "admin", "role": "admin",
             "headers_env": {"Authorization": "ADMIN_TOKEN"}},
            {"name": "anonimo", "role": "anonymous"},
        ],
        "endpoints": endpoints,
    }
    print(json.dumps(doc, ensure_ascii=False, indent=2))
    print("\n# Revise owner_id/owner_identity de cada endpoint, apague as "
          "identidades que não usar e rode com --config + --authorized.",
          file=sys.stderr)
    return 0



ALL_MODULES = {"authz", "authn", "xss", "websocket", "mcp", "surface",
               "recon", "injection", "fuzz", "cve", "hunter",
               "advanced", "crawl", "templates", "edge",
               "origin", "evasion"}


def _parse_modules(raw, config) -> set:
    value = raw or ""
    if not value and config is not None:
        cfg_modules = config.suite.get("modules") or []
        value = ",".join(cfg_modules) if isinstance(cfg_modules, list) \
            else str(cfg_modules)
    if not value:
        return {"authz", "surface"}
    if value.strip().lower() in ("all", "completo", "todos"):
        return set(ALL_MODULES)
    modules = {m.strip().lower() for m in value.split(",") if m.strip()}
    unknown = modules - ALL_MODULES
    if unknown:
        raise ValueError(f"módulos desconhecidos {sorted(unknown)} "
                         f"(use {', '.join(sorted(ALL_MODULES))} ou all)")
    return modules


def _config_from_target(target: str) -> Config:
    parsed = urllib.parse.urlparse(target)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError("--target deve ser URL http(s) completa")
    base = f"{parsed.scheme}://{parsed.netloc}"
    return Config(base_url=base,
                  identities=[Identity("anonimo", "anonymous"),
                              Identity("anonimo-2", "anonymous")],
                  endpoints=[], max_requests=3000)


def _translate_scan(argv: List[str]) -> List[str]:
    """`authz-matrix scan URL --authorized` -> flags com defaults espertos.

    Roda todos os módulos, gera relatorio.md + relatorio.html no diretório
    atual e mostra o dashboard. --fast limita a surface+cve; --stdout
    imprime Markdown em vez de gravar arquivos.
    """
    rest = list(argv[1:])
    if not rest or rest[0].startswith("-"):
        raise ValueError("uso: authz-matrix scan URL --authorized "
                         "[--fast] [--ai] [--stdout]")
    url, rest = rest[0], rest[1:]
    fast = "--fast" in rest
    stdout = "--stdout" in rest
    rest = [a for a in rest if a not in ("--fast", "--stdout")]
    out = ["--target", url]
    if not any(a == "--modules" or a.startswith("--modules=")
               for a in rest):
        out += ["--modules", "surface,cve" if fast else "all"]
    if not stdout:
        if not any(a in ("-o", "--output") for a in rest):
            out += ["-o", "relatorio.md"]
        if not any(a == "--html" for a in rest):
            out += ["--html", "relatorio.html"]
        if not any(a == "--sarif" for a in rest):
            out += ["--sarif", "relatorio.sarif"]
    return out + rest


def _update_cve_db(out_path: str) -> int:
    """Baixa o catálogo CISA KEV e grava a base embutida enriquecida.

    Rede só para o feed público da CISA; nenhum dado do alvo sai daqui.
    """
    request = urllib.request.Request(
        KEV_URL, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=30) as resp:
            kev_doc = json.loads(resp.read().decode("utf-8"))
    except Exception as exc:
        print(f"erro ao baixar o catálogo KEV: {exc}", file=sys.stderr)
        return 2
    entries = apply_kev(load_db(), kev_doc)
    marked = sum(1 for e in entries if e.get("kev"))
    doc = {"schema": 1,
           "source": "Base embutida + catálogo CISA KEV "
                     f"({kev_doc.get('catalogVersion', '?')})",
           "updated": str(kev_doc.get("dateReleased", ""))[:10],
           "entries": entries}
    Path(out_path).write_text(
        json.dumps(doc, ensure_ascii=False, indent=1, sort_keys=True)
        + "\n", encoding="utf-8")
    print(f"base gravada em {out_path}: {len(entries)} CVEs, "
          f"{marked} marcadas como exploração ativa (KEV). "
          f"Use com --cve-db {out_path}")
    return 0


def main(argv: Optional[List[str]] = None, _plan: Optional[dict] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "scan":
        try:
            argv = _translate_scan(argv)
        except ValueError as exc:
            print(f"erro: {exc}", file=sys.stderr)
            return 2
    if argv and argv[0] == "wizard":
        argv = ["--wizard"] + argv[1:]
    if argv and argv[0] == "completion":
        shell = argv[1] if len(argv) > 1 else ""
        try:
            print(completion_script(shell, build_parser()), end="")
        except ValueError as exc:
            print(f"erro: {exc}", file=sys.stderr)
            return 2
        return 0
    if argv and argv[0] == "update-cve-db":
        return _update_cve_db(argv[1] if len(argv) > 1 else "cves-kev.json")
    args = build_parser().parse_args(argv)
    if args.init_scope:
        Path(args.init_scope).write_text(
            json.dumps(scope_template(), ensure_ascii=False, indent=2)
            + "\n", encoding="utf-8")
        print(f"modelo de escopo gravado em {args.init_scope} — edite os "
              "alvos/autorização e rode com --scope " + args.init_scope)
        return 0
    if args.sign_scope:
        try:
            checksum = sign_scope(args.sign_scope)
        except (OSError, ValueError) as exc:
            print(f"erro: {exc}", file=sys.stderr)
            return 2
        print(f"escopo assinado (checksum {checksum[:16]}…): "
              f"{args.sign_scope}")
        return 0
    if args.wizard and _plan is None:
        try:
            _plan = run_wizard(palette=Palette(
                enabled=False if args.no_color else None))
        except (ValueError, EOFError, KeyboardInterrupt) as exc:
            print(f"erro: {exc}", file=sys.stderr)
            return 2
        args.authorized = True
        if not args.modules:
            args.modules = ",".join(_plan["modules"])
        if _plan.get("config") is None and not args.target:
            args.target = _plan["target"]
    try:
        if args.from_openapi:
            return _print_openapi_config(args)
        if not args.config and not args.target and not (
                _plan and _plan.get("config")):
            print("erro: informe --config ou --target", file=sys.stderr)
            return 2
        if not args.authorized:
            print("Uso responsável: esta suíte faz pentest (recon, injeção, "
                  "fuzzing, CVEs). Rode apenas em alvos próprios ou com "
                  "autorização expressa e confirme com --authorized.",
                  file=sys.stderr)
            return 2
        if _plan and _plan.get("config"):
            config = validate_config(_plan["config"])
        elif args.config:
            config = _load_config(args.config)
        else:
            config = _config_from_target(args.target)
        modules = _parse_modules(args.modules, config)
        if args.no_surface:
            modules.discard("surface")
        timeout = min(max(args.timeout, 1.0), MAX_TIMEOUT)
        delay = max(args.delay, MIN_DELAY, 1.0 / MAX_RPS_HARD)
        suite = config.suite or {}

        # Salvaguardas: escopo declarado, tetos e confirmação.
        scope = load_scope(args.scope) if args.scope else None
        audit_path = None if args.no_audit_log else (args.audit_log or None)
        operator = scope.operator if scope else getpass.getuser()
        if scope is not None:
            try:
                scope.check(config.base_url, modules,
                            aggressive=args.aggressive)
            except ValueError as exc:
                if not args.no_audit_log:
                    audit("recusado-fora-de-escopo", path=audit_path,
                          operator=operator, target=config.base_url,
                          modules=sorted(modules), motivo=str(exc),
                          scope=args.scope)
                raise
            delay = max(delay, 1.0 / scope.effective_max_rps)
        else:
            print("aviso: sem --scope. Recomendado declarar o escopo "
                  "(--init-scope escopo.json) para travar alvos, "
                  "validade e tetos. " + LEGAL_NOTICE, file=sys.stderr)
            if args.aggressive:
                raise ValueError("--aggressive exige arquivo de escopo "
                                 "(--scope) que o permita")
        if sys.stdin.isatty() and sys.stdout.isatty() and not args.yes \
                and not args.config and _plan is None:
            host = urllib.parse.urlparse(config.base_url).hostname or ""
            typed = input(f"Confirme o escopo digitando o host alvo "
                          f"({host}): ").strip()
            if typed != host:
                raise ValueError("confirmação de escopo não confere; "
                                 "execução cancelada")

        # Orçamento global anti-abuso compartilhado entre módulos HTTP.
        budget_limit = max(config.max_requests, 500)
        if scope is not None:
            budget_limit = min(budget_limit, scope.effective_max_requests)
        budget = {"count": 0, "limit": budget_limit}
        budget_lock = threading.Lock()
        first_headers: Dict[str, str] = {}
        for identity in config.identities:
            if identity.headers_env:
                first_headers = resolve_headers(identity)
                break

        # Rate-limit por espaçamento (thread-safe): paralelismo do
        # fuzzing acelera a espera de rede sem furar o teto de req/s.
        limiter = {"next": 0.0}
        backoff = BackoffPolicy(delay)
        cache: Dict[tuple, Response] = {}
        cache_lock = threading.Lock()

        def fetch_url(url, method="GET", data=None, headers=None,
                      raw_body=None, content_type=None, cacheable=False,
                      paced=True):
            effective_headers = first_headers if headers is None else headers
            cache_key = None
            if cacheable and method == "GET" and not args.no_cache:
                cache_key = (method, url,
                             tuple(sorted(effective_headers.items())))
                with cache_lock:
                    if cache_key in cache:
                        return cache[cache_key]
            with budget_lock:
                budget["count"] += 1
                over = budget["count"] > budget["limit"]
                now = time.monotonic()
                # paced=False só p/ o disparo paralelo do race do hunter
                # (paralelismo <=10, já limitado e atrás de --aggressive).
                wait = max(0.0, limiter["next"] - now) if paced else 0.0
                if paced:
                    # Backoff adaptativo: 429/503/Retry-After desacelera
                    # sozinho; nunca acelera além do teto do escopo.
                    wait = max(wait, backoff.wait_seconds())
                    limiter["next"] = max(now, limiter["next"]) + \
                        backoff.delay
            if over:
                return Response(status=None,
                                error="limite anti-abuso de requisições "
                                      "atingido")
            if wait > 0:
                time.sleep(wait)
            resp = fetch(url, method, effective_headers, timeout,
                         data=data, follow_redirects=False,
                         raw_body=raw_body, content_type=content_type)
            if paced:
                backoff.register(resp)
            if cache_key is not None and resp.status is not None:
                with cache_lock:
                    cache[cache_key] = resp
            return resp

        def fetch_url_cached(url, method="GET", data=None, headers=None,
                             **kwargs):
            return fetch_url(url, method, data, headers,
                             cacheable=True, **kwargs)

        palette = Palette(enabled=False if args.no_color else None)
        pretty = (args.format == "terminal" or
                  (args.format == "auto" and sys.stdout.isatty()))
        order = [m for m in ("origin", "edge", "evasion", "crawl", "authz",
                             "authn", "xss", "websocket", "mcp", "surface",
                             "recon", "injection", "advanced",
                             "fuzz", "hunter", "templates", "cve")
                 if m in modules]
        progress = Progress(order, palette=palette)
        if pretty:
            print(banner(palette), file=sys.stderr)

        cells = []
        findings = []
        crawl_targets = []
        if "origin" in modules:
            progress.step("origem atrás de CDN/WAF (DNS)")
            origin_host = urllib.parse.urlparse(
                config.base_url).hostname or ""
            findings.extend(find_origin(origin_host, fetch=fetch_url))
        if "edge" in modules:
            progress.step("borda (WAF/cache)")
            findings.extend(detect_waf(config.base_url, fetch_url))
        if "evasion" in modules:
            progress.step("evasão de WAF + virtual hosts")
            findings.extend(check_waf_evasion(config.base_url, fetch_url))
            findings.extend(check_vhosts(config.base_url, fetch_url))
        if "crawl" in modules:
            progress.step("crawler + endpoints JS")
            crawl_cfg = suite.get("crawl") or {}
            seeds = list(crawl_cfg.get("seeds") or [])
            if not seeds and args.target:
                parsed = urllib.parse.urlparse(args.target)
                seed = parsed.path or "/"
                if parsed.query:
                    seed += "?" + parsed.query
                seeds = [seed]
            if not seeds and config.endpoints:
                seeds = [ep.url() for ep in config.endpoints[:5]]
            crawled = crawl(
                config.base_url, fetch_url_cached, seeds=seeds or ["/"],
                max_pages=int(crawl_cfg.get(
                    "max_pages", args.crawl_pages)),
                max_depth=int(crawl_cfg.get(
                    "max_depth", args.crawl_depth)))
            findings.extend(crawled.findings)
            crawl_targets = crawled.param_targets()
        if "authz" in modules:
            progress.step("matriz de autorização")
        if "authz" in modules and config.endpoints:
            fetch_fn = make_fetch(config, timeout, delay)
            cells = run_matrix(config, fetch_fn)
            if args.confirm:
                cells = confirm_findings(config, cells, fetch_fn)

        surface = []
        if "surface" in modules:
            progress.step("superfície web/nuvem")
            resolved = {i.name: resolve_headers(i) for i in config.identities}
            tokens = {}
            for name, headers in resolved.items():
                auth = headers.get("Authorization", "")
                if auth.lower().startswith("bearer "):
                    tokens[name] = auth[7:]

            def fetch_raw(path, extra, method):
                return fetch_url_cached(config.base_url + path, method,
                                        headers=extra)

            surface = run_surface(config.base_url, fetch_raw,
                                  jwt_tokens=tokens, timeout=timeout)

        recon_results = []
        host = (suite.get("recon") or {}).get("host") or \
            urllib.parse.urlparse(config.base_url).hostname or ""
        if "recon" in modules:
            progress.step("recon de portas")
            recon_cfg = suite.get("recon") or {}
            ports = parse_ports(args.ports or str(recon_cfg.get("ports", "")))
            if args.use_nmap or recon_cfg.get("use_nmap"):
                recon_results = run_nmap(host, ports)
            else:
                recon_results = scan_host(
                    host, ports,
                    timeout=min(timeout, 3.0),
                    workers=int(recon_cfg.get("workers", 30)))
            findings.extend(recon_findings(host, recon_results))

        if "injection" in modules:
            progress.step("injeção")
            inj_cfg = suite.get("injection") or {}
            targets = list(inj_cfg.get("targets") or [])
            if not targets and args.target:
                parsed = urllib.parse.urlparse(args.target)
                params = {k: v[0] for k, v in
                          urllib.parse.parse_qs(parsed.query).items()}
                if params:
                    targets = [{"path": parsed.path or "/",
                                "params": params}]
            if not targets and args.target:
                # scan em um comando: sonda parâmetros comuns da rota
                parsed = urllib.parse.urlparse(args.target)
                targets = [{"path": parsed.path or "/",
                            "params": {"q": "teste", "id": "1"}}]
            if not targets:
                raise ValueError(
                    "módulo injection sem alvos: defina injection.targets "
                    "na config ou passe --target com query string")
            allowlist = list(inj_cfg.get("ssrf_allowlist") or [])
            for item in args.ssrf_allow:
                url, _, marker = item.partition("|")
                if not marker:
                    raise ValueError("--ssrf-allow exige formato URL|MARCADOR")
                allowlist.append({"url": url, "marker": marker})
            known = {(x.get("path"), tuple(sorted(
                (x.get("params") or {}).keys()))) for x in targets}
            for extra in crawl_targets:
                key = (extra["path"], tuple(sorted(extra["params"])))
                if key not in known:
                    targets.append(extra)
            injector = Injector(config.base_url, fetch_url,
                                ssrf_allowlist=allowlist,
                                checks=inj_cfg.get("checks"))
            findings.extend(injector.run(targets))

        if "fuzz" in modules:
            progress.step("fuzzing")
            fuzz_cfg = suite.get("fuzz") or {}
            if fuzz_cfg.get("content", True):
                words = load_wordlist(args.wordlist or
                                      fuzz_cfg.get("wordlist"))
                findings.extend(discover_content(
                    config.base_url, fetch_url_cached, wordlist=words,
                    workers=args.workers))
            param_path = fuzz_cfg.get("param_path") or ""
            if not param_path and args.target:
                param_path = urllib.parse.urlparse(args.target).path or "/"
            if fuzz_cfg.get("params", True) and param_path:
                findings.extend(fuzz_parameters(
                    config.base_url, param_path, fetch_url_cached,
                    base_params=fuzz_cfg.get("base_params") or {},
                    workers=args.workers))

        if "hunter" in modules:
            progress.step("caçador de falhas novas")
            hunter_cfg = suite.get("hunter") or {}
            seeds = list(hunter_cfg.get("targets") or [])
            if not seeds:
                seeds = list((suite.get("injection") or {}).get("targets")
                             or [])
            if not seeds and args.target:
                parsed = urllib.parse.urlparse(args.target)
                params = {k: v[0] for k, v in
                          urllib.parse.parse_qs(parsed.query).items()}
                seeds = [{"path": parsed.path or "/",
                          "params": params or {"q": "teste", "id": "1"}}]
            if not seeds and config.endpoints:
                seeds = [{"path": ep.url(),
                          "params": {"id": ep.owner_id or "1"}}
                         for ep in config.endpoints[:5]]
            known = {(x.get("path"), tuple(sorted(
                (x.get("params") or {}).keys()))) for x in seeds}
            for extra in crawl_targets:
                key = (extra["path"], tuple(sorted(extra["params"])))
                if key not in known:
                    seeds.append(extra)
            identities = []
            for identity in config.identities:
                identities.append((identity.name, identity.role,
                                   resolve_headers(identity)
                                   if identity.headers_env else {}))
            hunter = Hunter(
                config.base_url, fetch_url, identities=identities,
                max_cases=int(hunter_cfg.get("max_cases", 150)),
                aggressive=args.aggressive)
            findings.extend(hunter.run(
                seeds, logic_targets=hunter_cfg.get("logic") or []))
            for note in hunter.skipped:
                print(f"hunter: {note}", file=sys.stderr)

        if "advanced" in modules:
            progress.step("avançado (JWT/GraphQL/XXE/OAuth/NoSQL)")
            adv_cfg = suite.get("advanced") or {}
            tokens = {}
            for identity in config.identities:
                if identity.headers_env:
                    auth = resolve_headers(identity).get(
                        "Authorization", "")
                    if auth.lower().startswith("bearer "):
                        tokens[identity.name] = auth[7:]
            nosql_targets = list(adv_cfg.get("nosql_targets") or
                                 (suite.get("injection") or {}).get(
                                     "targets") or [])
            if not nosql_targets and args.target:
                parsed = urllib.parse.urlparse(args.target)
                params = {k: v[0] for k, v in
                          urllib.parse.parse_qs(parsed.query).items()}
                if params:
                    nosql_targets = [{"path": parsed.path or "/",
                                      "params": params}]
            scanner = AdvancedScanner(
                config.base_url, fetch_url, jwt_tokens=tokens,
                config=adv_cfg, nosql_targets=nosql_targets)
            findings.extend(scanner.run())

        if "authn" in modules:
            progress.step("autenticação e sessão")
            authn = AuthnScanner(config.base_url, fetch_url,
                                 config=suite.get("authn") or {})
            findings.extend(authn.run())
            for note in authn.skipped:
                print(f"authn: {note}", file=sys.stderr)

        if "xss" in modules:
            progress.step("XSS armazenado/DOM")
            xss_cfg = suite.get("xss") or {}
            dom_paths = list(xss_cfg.get("dom_paths") or [])
            if not dom_paths and args.target:
                dom_paths = [urllib.parse.urlparse(args.target).path or "/"]
            xss = XssScanner(config.base_url, fetch_url, config=xss_cfg)
            findings.extend(xss.run(dom_paths=dom_paths or None))
            for note in xss.skipped:
                print(f"xss: {note}", file=sys.stderr)

        if "websocket" in modules:
            progress.step("WebSocket (handshake/origem)")

            def _ws_budget() -> bool:
                with budget_lock:
                    budget["count"] += 1
                    return budget["count"] <= budget["limit"]

            ws = WebSocketScanner(config.base_url,
                                  config=suite.get("websocket") or {},
                                  timeout=min(timeout, 5.0),
                                  on_request=_ws_budget)
            findings.extend(ws.run())
            for note in ws.skipped:
                print(f"websocket: {note}", file=sys.stderr)

        if "mcp" in modules:
            progress.step("MCP (agentes/ferramentas, somente leitura)")
            mcp_cfg = dict(suite.get("mcp") or {})
            if not mcp_cfg.get("paths") and args.target:
                target_path = urllib.parse.urlparse(args.target).path
                if target_path and target_path != "/":
                    mcp_cfg["paths"] = [target_path, "/mcp"]
            mcp = McpScanner(config.base_url, fetch_url, config=mcp_cfg,
                             auth_headers=first_headers)
            findings.extend(mcp.run())
            for note in mcp.skipped:
                print(f"mcp: {note}", file=sys.stderr)

        if "templates" in modules:
            progress.step("templates declarativos")
            tpl_cfg = suite.get("templates") or {}
            tags = [x.strip() for x in
                    (args.template_tags or
                     ",".join(tpl_cfg.get("tags") or [])).split(",")
                    if x.strip()]
            findings.extend(run_templates(
                config.base_url, fetch_url_cached,
                templates=load_templates(
                    args.templates or tpl_cfg.get("path", "")),
                tags=tags or None))
        if "edge" in modules:
            edge_cfg = suite.get("edge") or {}
            cache_path = edge_cfg.get("cache_path") or (
                urllib.parse.urlparse(args.target).path
                if args.target else "/") or "/"
            findings.extend(check_cache_poisoning(
                config.base_url, fetch_url, path=cache_path))
        if "cve" in modules:
            progress.step("CVEs conhecidas")
            entries = load_db(args.cve_db or (suite.get("cve") or {}).get("db"))
            if args.kev_file:
                entries = apply_kev(entries, json.loads(
                    Path(args.kev_file).read_text(encoding="utf-8")))
            prints = []
            open_ports = []
            for result in recon_results:
                if result.state == "open":
                    open_ports.append(result.port)
                    for product, version in result.fingerprints:
                        prints.append((product, version,
                                       f"{host}:{result.port}"))
            base_resp = fetch_url_cached(config.base_url + "/", "GET",
                                         headers={})
            prints.extend(fingerprints_from_headers(
                base_resp.headers or {}, config.base_url))
            findings.extend(match_cves(prints, entries,
                                       open_ports=open_ports))

        # Dedupe entre módulos (ex.: cookie fraco em surface e authn
        # com chaves distintas continuam; mesma chave, fica a primeira).
        seen_keys = set()
        unique_findings = []
        for finding in findings:
            if finding.key not in seen_keys:
                seen_keys.add(finding.key)
                unique_findings.append(finding)
        findings = unique_findings

        progress.finish()
        diff = None
        findings_diff = None
        if args.baseline:
            baseline_text = Path(args.baseline).read_text(encoding="utf-8")
            if cells:
                diff = diff_against(cells, load_baseline(baseline_text))
            findings_diff = diff_findings(
                findings, load_baseline_findings(baseline_text))
    except (OSError, ValueError) as exc:
        print(f"erro: {exc}", file=sys.stderr)
        return 2

    ai_report = None
    if not args.no_ai:
        ai_report = build_ai_report(
            grade_suite(cells, findings), findings=findings, cells=cells,
            surface=surface, base_url=config.base_url, use_llm=args.ai)
    markdown = to_markdown(config, cells, diff, surface,
                           findings=findings, recon=recon_results,
                           findings_diff=findings_diff, ai=ai_report)
    if args.output:
        Path(args.output).write_text(markdown, encoding="utf-8")
        print(f"relatório salvo em {args.output}")
    elif pretty:
        prioridades = (ai_report or {}).get("prioridades") or []
        print(render_dashboard(
            config.base_url, grade_suite(cells, findings), prioridades,
            resumo=(ai_report or {}).get("resumo_executivo", ""),
            fonte=(ai_report or {}).get("fonte", ""), palette=palette))
        print("Relatório completo: rode com -o relatorio.md "
              "--html relatorio.html (ou use o comando scan).")
    else:
        print(markdown)
    if args.output and pretty and ai_report:
        print(render_dashboard(
            config.base_url, grade_suite(cells, findings),
            ai_report.get("prioridades") or [],
            resumo=ai_report.get("resumo_executivo", ""),
            fonte=ai_report.get("fonte", ""), palette=palette))
    if args.json_out:
        Path(args.json_out).write_text(
            to_json(config, cells, diff, surface, findings=findings,
                    recon=recon_results, findings_diff=findings_diff,
                    ai=ai_report),
            encoding="utf-8")
        print(f"relatório JSON salvo em {args.json_out}")
    if args.sarif_out:
        Path(args.sarif_out).write_text(
            to_sarif(config, cells, surface, findings=findings),
            encoding="utf-8")
        print(f"relatório SARIF salvo em {args.sarif_out}")
    if args.html_out:
        Path(args.html_out).write_text(
            to_html(config, cells, diff, surface, findings=findings,
                    recon=recon_results, findings_diff=findings_diff,
                    ai=ai_report),
            encoding="utf-8")
        print(f"relatório HTML salvo em {args.html_out}")
    if args.baseline_out:
        Path(args.baseline_out).write_text(
            json.dumps(baseline_document_suite(cells, config.base_url,
                                               findings),
                       ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"baseline salvo em {args.baseline_out}")

    if not args.no_audit_log:
        audit("execucao", path=audit_path, operator=operator,
              target=config.base_url, modules=sorted(modules),
              aggressive=args.aggressive,
              scope=(args.scope or None),
              scope_checksum=(scope.checksum[:16] if scope else None),
              grade=grade_suite(cells, findings),
              findings=len(findings), cells=len(cells),
              requests=budget["count"])
    vulnerable = any(c.verdict == "vulnerable" for c in cells) or any(
        f.severity in ("alta", "media") for f in surface) or any(
        f.severity in ("critica", "alta", "media") for f in findings)
    has_regression = bool((diff and diff.has_regression) or
                          (findings_diff and findings_diff.has_regression))
    if args.baseline and args.only_regressions:
        return 1 if has_regression else 0
    if vulnerable or has_regression:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
