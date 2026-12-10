"""Camada de IA embutida: explicação, priorização e resumo executivo.

Dois modos, zero dependências:

1. **Offline (padrão)** — base local de conhecimento por tipo de achado:
   o que é, impacto real, como corrigir (com exemplo de código) e
   referências OWASP/CWE. Funciona sem chave, sem rede, sem custo.
2. **LLM do próprio usuário (opcional, ``--ai``)** — usa a chave que o
   operador já tem no ambiente (``OPENAI_API_KEY`` ou
   ``ANTHROPIC_API_KEY``; endpoint/modelo configuráveis) para gerar um
   resumo executivo sob medida. Só metadados redigidos dos achados são
   enviados (título, severidade, alvo, detalhe) — evidência nunca sai
   da máquina. Qualquer erro cai de volta para o modo offline.
"""

from __future__ import annotations

import json
import os
import urllib.request
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

from .findings import SEVERITY_WEIGHT, sort_findings

# --------------------------------------------------------------------------
# Base local de conhecimento (offline)
# --------------------------------------------------------------------------

# chave -> explicação. Chaves casam por prefixo: "sqli-erro" -> "sqli",
# "cve-2021-41773" -> "cve".
KNOWLEDGE: Dict[str, Dict[str, str]] = {
    "bola": {
        "titulo": "BOLA — acesso a objeto de outro usuário",
        "o_que_e": "Trocando o ID na URL, um usuário lê (ou altera) dados "
                   "que pertencem a outra conta. É a falha nº 1 de APIs "
                   "(OWASP API1:2023).",
        "impacto": "Vazamento em massa de dados de clientes: faturas, "
                   "documentos, perfis. Com IDs sequenciais, um script "
                   "enumera a base inteira em minutos.",
        "correcao": "Em toda requisição, verifique no servidor se o objeto "
                    "pertence ao usuário autenticado. ID imprevisível "
                    "(UUID) ajuda, mas não substitui a checagem.",
        "codigo": "# errado: confia no id da URL\n"
                  "fatura = db.get(Fatura, id)\n"
                  "# certo: escopo do dono na consulta\n"
                  "fatura = db.query(Fatura).filter_by(\n"
                  "    id=id, dono_id=usuario_atual.id).first_or_404()",
        "referencias": "OWASP API Security Top 10 — API1:2023 BOLA · CWE-639",
    },
    "bfla": {
        "titulo": "BFLA — função privilegiada sem autorização",
        "o_que_e": "Uma rota de admin/gerente responde para usuário comum "
                   "ou anônimo. Esconder o botão no front não protege a "
                   "função (OWASP API5:2023).",
        "impacto": "Escalação de privilégio: relatórios, gestão de "
                   "usuários, configurações — tudo que a função expõe.",
        "correcao": "Autorização por papel no servidor em toda rota "
                    "privilegiada, deny by default, testada com conta "
                    "comum e anônima.",
        "codigo": "@requer_papel('admin')\ndef relatorio_geral(): ...\n"
                  "# + teste automatizado: usuário comum recebe 403",
        "referencias": "OWASP API Security Top 10 — API5:2023 BFLA · CWE-862",
    },
    "bopla": {
        "titulo": "BOPLA — propriedade sensível exposta na resposta",
        "o_que_e": "A API devolve campos que não deveria: hash de senha, "
                   "CPF, token, notas internas (OWASP API3:2023).",
        "impacto": "Hash vazado vira senha quebrada offline; CPF/token "
                   "vazado vira fraude e invasão de conta.",
        "correcao": "Allowlist de campos na serialização, por papel. "
                    "Nunca serialize o objeto do banco direto.",
        "codigo": "# errado: return jsonify(usuario.__dict__)\n"
                  "# certo:\n"
                  "return {\"id\": u.id, \"nome\": u.nome, \"email\": u.email}",
        "referencias": "OWASP API Security Top 10 — API3:2023 BOPLA · CWE-213",
    },
    "xss": {
        "titulo": "XSS refletido — script injetado na página",
        "o_que_e": "O parâmetro volta na página sem codificação e o "
                   "navegador executa como código no domínio da vítima.",
        "impacto": "Roubo de sessão, ações em nome da vítima, "
                   "defacement e phishing convincente no seu domínio.",
        "correcao": "Codifique a saída conforme o contexto (HTML, "
                    "atributo, JS) — frameworks modernos fazem isso por "
                    "padrão; evite innerHTML com dado do usuário. CSP é "
                    "defesa em profundidade.",
        "codigo": "// errado: el.innerHTML = termoBuscado\n"
                  "// certo:  el.textContent = termoBuscado",
        "referencias": "OWASP Top 10 — A03:2021 Injection · CWE-79",
    },
    "sqli": {
        "titulo": "SQL injection — consulta montada com entrada do usuário",
        "o_que_e": "O parâmetro entra direto no SQL e o atacante controla "
                   "a consulta: lê, altera ou apaga o banco.",
        "impacto": "Comprometimento total dos dados — e, dependendo do "
                   "banco, do servidor. É a falha mais explorada da web.",
        "correcao": "Consultas parametrizadas (prepared statements) em "
                    "100% dos acessos; ORM com binding; nunca concatenar "
                    "string em SQL.",
        "codigo": "# errado: f\"SELECT * FROM p WHERE id={id}\"\n"
                  "# certo:\n"
                  "cur.execute(\"SELECT * FROM p WHERE id=%s\", (id,))",
        "referencias": "OWASP Top 10 — A03:2021 Injection · CWE-89",
    },
    "ssti": {
        "titulo": "SSTI — injeção em template do servidor",
        "o_que_e": "A entrada do usuário é avaliada como expressão do "
                   "motor de templates (Jinja2, Twig, Freemarker...).",
        "impacto": "Frequentemente escala para execução remota de código "
                   "(RCE) no servidor.",
        "correcao": "Nunca monte template com dado do usuário; passe o "
                    "dado como variável e use sandbox/autoescape.",
        "codigo": "# errado: render_template_string('Olá ' + nome)\n"
                  "# certo:  render_template('ola.html', nome=nome)",
        "referencias": "OWASP — Server-Side Template Injection · CWE-1336",
    },
    "path-traversal": {
        "titulo": "Path traversal/LFI — leitura de arquivo arbitrário",
        "o_que_e": "Com ../ no parâmetro, dá para sair da pasta prevista "
                   "e ler /etc/passwd, .env, código-fonte, backups.",
        "impacto": "Vazamento de segredos e credenciais; porta de entrada "
                   "para comprometimento completo.",
        "correcao": "Resolva o caminho final e confirme que está dentro "
                    "da pasta permitida; melhor: sirva por ID, não por "
                    "nome de arquivo.",
        "codigo": "base = Path('/var/arquivos').resolve()\n"
                  "alvo = (base / nome).resolve()\n"
                  "if base not in alvo.parents: abort(404)",
        "referencias": "OWASP — Path Traversal · CWE-22",
    },
    "open-redirect": {
        "titulo": "Open redirect — redirecionamento para site externo",
        "o_que_e": "O parâmetro de destino aceita URL externa; o link "
                   "parece do seu domínio, mas leva para o golpe.",
        "impacto": "Phishing de alta credibilidade e desvio de fluxos "
                   "OAuth (roubo de código/token).",
        "correcao": "Allowlist de destinos internos (caminhos relativos) "
                    "ou mapeamento por ID.",
        "codigo": "if not destino.startswith('/') or destino.startswith('//'):\n"
                  "    destino = '/'",
        "referencias": "CWE-601",
    },
    "ssrf": {
        "titulo": "SSRF — o servidor busca URL escolhida pelo atacante",
        "o_que_e": "A aplicação faz requisição para onde o atacante "
                   "manda: rede interna, metadados de nuvem "
                   "(169.254.169.254), serviços sem autenticação.",
        "impacto": "Roubo de credenciais da nuvem e acesso à rede "
                   "interna a partir de um servidor confiável.",
        "correcao": "Allowlist de hosts/esquemas, bloqueio de IPs "
                    "privados/link-local após resolver DNS, IMDSv2 na "
                    "AWS, timeout e sem seguir redirect para fora.",
        "codigo": "# valide host resolvido ∉ faixas privadas antes de buscar;\n"
                  "# prefira allowlist de domínios conhecidos",
        "referencias": "OWASP Top 10 — A10:2021 SSRF · CWE-918",
    },
    "command-injection": {
        "titulo": "Command injection — comando do sistema via parâmetro",
        "o_que_e": "A entrada chega a um shell (os.system, exec) e o "
                   "atacante encadeia comandos próprios.",
        "impacto": "Execução remota de código: o servidor inteiro vira "
                   "do atacante.",
        "correcao": "Não invoque shell com dado do usuário; use API "
                    "nativa ou subprocess com lista de argumentos e "
                    "allowlist de valores.",
        "codigo": "# errado: os.system(f'ping {host}')\n"
                  "# certo:  subprocess.run(['ping','-c','1',host_validado])",
        "referencias": "CWE-78",
    },
    "crlf": {
        "titulo": "CRLF/header injection — quebra de cabeçalho HTTP",
        "o_que_e": "Quebras de linha no parâmetro injetam cabeçalhos ou "
                   "corpo na resposta (response splitting).",
        "impacto": "Cache poisoning, fixação de cookie/sessão e XSS via "
                   "cabeçalho forjado.",
        "correcao": "Remova CR/LF de qualquer valor que vá para "
                    "cabeçalho; use as APIs do framework, que já "
                    "validam isso.",
        "codigo": "valor = valor.replace('\\r', '').replace('\\n', '')",
        "referencias": "CWE-113",
    },
    "conteudo-descoberto": {
        "titulo": "Conteúdo sensível descoberto por fuzzing",
        "o_que_e": "Caminho previsível responde publicamente: .git, "
                   ".env, backup, painel, actuator, swagger...",
        "impacto": "De vazamento de segredo/código-fonte a painel admin "
                   "exposto para força bruta.",
        "correcao": "Remova do servidor público; o que precisar existir, "
                    "atrás de autenticação e fora da raiz web. Rotacione "
                    "qualquer segredo que já esteve exposto.",
        "codigo": "# nginx: location ~ /\\.(git|env) { deny all; }",
        "referencias": "OWASP Top 10 — A05:2021 Security Misconfiguration · CWE-538",
    },
    "parametro-oculto": {
        "titulo": "Parâmetro oculto aceito pela aplicação",
        "o_que_e": "Parâmetro não documentado (debug, admin, role...) "
                   "muda o comportamento da resposta.",
        "impacto": "Pode revelar debug, pular validações ou elevar "
                   "privilégio dependendo do parâmetro.",
        "correcao": "Remova parâmetros de debug de produção e valide a "
                    "lista de parâmetros aceitos por rota.",
        "codigo": "# aceite só os parâmetros da rota; ignore/logue o resto",
        "referencias": "CWE-472",
    },
    "cve": {
        "titulo": "CVE conhecida na versão detectada",
        "o_que_e": "O produto/versão identificado tem vulnerabilidade "
                   "pública catalogada. A verificação é segura: nada "
                   "foi explorado.",
        "impacto": "Exploit público costuma existir; scanners da "
                   "internet procuram exatamente essa versão.",
        "correcao": "Atualize para a versão corrigida do fornecedor e "
                    "confirme com nova varredura. Atenção a backports: "
                    "a distro pode já ter corrigido sem mudar o número.",
        "codigo": "# atualize o pacote e reinicie o serviço;\n"
                  "# depois rode o authz-matrix de novo p/ confirmar",
        "referencias": "NVD/CVE — ver o identificador no achado",
    },
    "headers": {
        "titulo": "Cabeçalhos de segurança ausentes/fracos",
        "o_que_e": "Faltam proteções do navegador: HSTS, CSP, "
                   "X-Content-Type-Options, anti-clickjacking...",
        "impacto": "Downgrade para HTTP, clickjacking, sniffing de "
                   "conteúdo e XSS mais fácil de explorar.",
        "correcao": "Adicione os cabeçalhos na borda (proxy/CDN) para "
                    "todas as respostas, começando por HSTS e CSP em "
                    "modo report-only.",
        "codigo": "add_header Strict-Transport-Security "
                  "\"max-age=31536000; includeSubDomains\" always;\n"
                  "add_header X-Content-Type-Options nosniff always;",
        "referencias": "OWASP Secure Headers Project · CWE-693",
    },
    "cookies": {
        "titulo": "Cookie sem flags de proteção",
        "o_que_e": "Cookie de sessão sem HttpOnly/Secure/SameSite pode "
                   "ser lido por script, viajar em HTTP ou ser enviado "
                   "em requisição forjada (CSRF).",
        "impacto": "Roubo/fixação de sessão e CSRF.",
        "correcao": "HttpOnly + Secure + SameSite=Lax (ou Strict) em "
                    "todo cookie de sessão; prefixo __Host- quando "
                    "possível.",
        "codigo": "Set-Cookie: sessao=...; HttpOnly; Secure; SameSite=Lax; Path=/",
        "referencias": "OWASP Session Management · CWE-1004",
    },
    "cors": {
        "titulo": "CORS permissivo demais",
        "o_que_e": "A API reflete qualquer Origin (ainda mais grave com "
                   "credenciais), deixando qualquer site ler respostas "
                   "autenticadas da vítima.",
        "impacto": "Site malicioso lê dados da conta da vítima no "
                   "navegador dela.",
        "correcao": "Allowlist explícita de origens; nunca reflita "
                    "Origin com Access-Control-Allow-Credentials.",
        "codigo": "origens = {'https://app.exemplo.com'}\n"
                  "if origin in origens: ecoa a origem + Vary: Origin",
        "referencias": "OWASP — CORS · CWE-942",
    },
    "jwt": {
        "titulo": "JWT fraco ou mal validado",
        "o_que_e": "Token com alg=none, sem expiração, segredo fraco ou "
                   "kid/jku controlável permite forjar identidade.",
        "impacto": "Impersonação de qualquer usuário, inclusive admin.",
        "correcao": "Fixe o algoritmo esperado no servidor, segredo "
                    "forte/rotacionado, exp curto e validação completa "
                    "de assinatura, iss e aud.",
        "codigo": "jwt.decode(token, chave, algorithms=['HS256'],\n"
                  "           audience='api', issuer='auth')",
        "referencias": "OWASP — JWT Security · CWE-347",
    },
    "exposicao": {
        "titulo": "Endpoint sensível exposto",
        "o_que_e": "Rota que não deveria ser pública responde: "
                   "metadados, métricas, debug, documentação interna...",
        "impacto": "Reconhecimento gratuito para o atacante e, às "
                   "vezes, segredo/credencial direto.",
        "correcao": "Autenticação + rede privada para rotas "
                    "operacionais; remova o que não for necessário.",
        "codigo": "# restrinja por IP/rede interna e autenticação forte",
        "referencias": "CWE-200",
    },
    "vazamento": {
        "titulo": "Vazamento de informação na resposta",
        "o_que_e": "Banner de versão, stack trace ou mensagem de erro "
                   "detalhada entrega o mapa do sistema.",
        "impacto": "Acelera o ataque: o atacante sabe produto, versão "
                   "e estrutura interna.",
        "correcao": "Erros genéricos para o cliente, detalhe só no log; "
                    "remova banners de versão.",
        "codigo": "# server_tokens off; (nginx) / ServerTokens Prod (Apache)",
        "referencias": "CWE-209",
    },
    "metodos": {
        "titulo": "Método HTTP perigoso habilitado",
        "o_que_e": "TRACE/TRACK/PUT/DELETE respondem onde não deveriam.",
        "impacto": "TRACE facilita roubo de cabeçalho (XST); escrita "
                   "aberta pode alterar/apagar recurso.",
        "correcao": "Desabilite métodos não usados no servidor/proxy.",
        "codigo": "# Apache: TraceEnable off · nginx: limite por rota",
        "referencias": "CWE-16",
    },
    "tls": {
        "titulo": "TLS fraco ou certificado problemático",
        "o_que_e": "Protocolo antigo, cifra fraca ou certificado "
                   "vencido/autoassinado quebra a confiança do canal.",
        "impacto": "Interceptação (MITM) e usuários treinados a ignorar "
                   "alerta de certificado.",
        "correcao": "TLS 1.2+ (ideal 1.3), certificado válido com "
                    "renovação automática e HSTS.",
        "codigo": "# Let's Encrypt + renovação automática; ssl_protocols TLSv1.2 TLSv1.3;",
        "referencias": "CWE-326",
    },
    "cloud": {
        "titulo": "Risco de metadados de nuvem",
        "o_que_e": "O alvo aponta para o serviço de metadados da nuvem "
                   "ou o expõe de forma alcançável.",
        "impacto": "Credenciais temporárias da instância = acesso à "
                   "conta de nuvem.",
        "correcao": "IMDSv2 obrigatório, bloqueio de saída para "
                    "169.254.169.254 na aplicação e menor privilégio "
                    "no papel da instância.",
        "codigo": "# AWS: HttpTokens=required (IMDSv2) na instância",
        "referencias": "OWASP — SSRF/Cloud metadata · CWE-918",
    },
    "porta": {
        "titulo": "Serviço de rede exposto",
        "o_que_e": "Porta de gerência/banco/cache aberta para a rede "
                   "testada (Docker, Redis, Mongo, SMB, RDP...).",
        "impacto": "Esses serviços raramente foram feitos para "
                   "internet: viram invasão direta ou ransomware.",
        "correcao": "Feche no firewall; acesso só por VPN/rede privada "
                    "e com autenticação forte.",
        "codigo": "# ufw deny 2375/tcp · bind do serviço em 127.0.0.1/rede privada",
        "referencias": "CWE-668",
    },
}

KNOWLEDGE.update({
    "anomalia": {
        "titulo": "Anomalia descoberta por fuzzing inteligente",
        "o_que_e": "Uma mutação da entrada gerou comportamento não "
                   "previsto (500, stack trace, tempo/tamanho fora do "
                   "padrão). É candidato a falha nova: a causa raiz "
                   "precisa de confirmação manual.",
        "impacto": "De vazamento de detalhe interno a negação de "
                   "serviço e, às vezes, o primeiro passo de uma "
                   "exploração maior.",
        "correcao": "Valide tipo/faixa/formato no servidor, erro "
                    "genérico para o cliente e log detalhado só interno.",
        "codigo": "# valide na borda; 400 genérico; stack trace nunca sai",
        "referencias": "OWASP — Fuzzing / CWE-20 (validação de entrada)",
    },
    "diferencial": {
        "titulo": "Divergência entre papéis (análise diferencial)",
        "o_que_e": "A mesma entrada devolveu conteúdo sensível para "
                   "quem não deveria recebê-lo.",
        "impacto": "Vazamento de dados sem nem precisar de conta.",
        "correcao": "Autenticação/autorização no servidor por rota e "
                    "por objeto.",
        "codigo": "# deny by default; teste anônimo x autenticado no CI",
        "referencias": "OWASP API5:2023 BFLA · CWE-862",
    },
    "id-sequencial": {
        "titulo": "ID sequencial enumerável",
        "o_que_e": "IDs vizinhos respondem com conteúdo próprio: "
                   "enumerar a base é trivial.",
        "impacto": "Se não houver checagem de dono, vira BOLA em massa.",
        "correcao": "Checagem de dono no servidor; UUID como extra.",
        "codigo": "# escopo do dono na consulta (ver BOLA)",
        "referencias": "OWASP API1:2023 BOLA · CWE-639",
    },
    "valor-negativo": {
        "titulo": "Valor negativo/zero aceito",
        "o_que_e": "Quantidade/valor negativo gerou resultado negativo "
                   "aceito pelo sistema.",
        "impacto": "Crédito indevido, desconto invertido, saldo "
                   "manipulado — prejuízo direto.",
        "correcao": "Valide faixa no servidor e recalcule totais lá; "
                    "nunca confie em valor vindo do cliente.",
        "codigo": "if not (0 < quantidade <= 1000): abort(400)",
        "referencias": "CWE-20 / lógica de negócio (OWASP WSTG-BUSL)",
    },
    "troca-tenant": {
        "titulo": "Troca de tenant aceita",
        "o_que_e": "Mudar o identificador de empresa/tenant no "
                   "parâmetro retornou dados de outro contexto.",
        "impacto": "Quebra total do isolamento multi-tenant.",
        "correcao": "Tenant derivado da sessão, nunca do parâmetro.",
        "codigo": "# tenant = sessao.tenant_id (ignorar o do cliente)",
        "referencias": "OWASP API1:2023 BOLA · CWE-639",
    },
    "reuso": {
        "titulo": "Reuso de cupom/token aceito",
        "o_que_e": "Operação de uso único foi aceita mais de uma vez.",
        "impacto": "Desconto/resgate infinito; prejuízo e abuso.",
        "correcao": "Consumo atômico na primeira utilização "
                    "(UPDATE ... WHERE usado=0).",
        "codigo": "cur.execute('UPDATE cupom SET usado=1 WHERE codigo=%s "
                  "AND usado=0', (codigo,)); assert cur.rowcount == 1",
        "referencias": "OWASP WSTG-BUSL · CWE-837",
    },
    "race": {
        "titulo": "Race condition provável",
        "o_que_e": "Requisições paralelas furaram uma operação que "
                   "deveria ser única (estoque, saldo, resgate).",
        "impacto": "Venda além do estoque, saque duplicado, cupom "
                   "multiplicado.",
        "correcao": "Atomicidade no banco ou lock por recurso; "
                    "chave de idempotência por operação.",
        "codigo": "UPDATE estoque SET qtd=qtd-1 WHERE item=%s AND qtd>0",
        "referencias": "CWE-362 (race condition)",
    },
})

_GENERIC = {
    "titulo": "Achado de segurança",
    "o_que_e": "Comportamento que foge do esperado seguro para este "
               "tipo de sistema.",
    "impacto": "Depende do contexto; trate pela severidade indicada e "
               "confirme manualmente antes de fechar.",
    "correcao": "Siga a correção do achado e reteste com a mesma "
                "ferramenta para confirmar.",
    "codigo": "",
    "referencias": "OWASP Top 10 / API Security Top 10",
}


def _knowledge_for(check: str) -> Dict[str, str]:
    check = (check or "").lower()
    if check in KNOWLEDGE:
        return KNOWLEDGE[check]
    for prefix, entry in KNOWLEDGE.items():
        if check.startswith(prefix):
            return entry
    return _GENERIC


def explain(check: str) -> Dict[str, str]:
    """Explicação offline de um tipo de achado (cópia, segura p/ mutar)."""
    return dict(_knowledge_for(check))


# --------------------------------------------------------------------------
# Priorização por impacto real
# --------------------------------------------------------------------------

_CONFIDENCE_FACTOR = {"confirmado": 1.0, "provavel": 0.7, "versao": 0.6}
# Checks que costumam virar comprometimento direto sobem na fila.
_EXPLOIT_BONUS = {"command-injection": 15, "ssti": 12, "ssrf": 8,
                  "path-traversal": 8, "bola": 8, "bfla": 8}


def _as_dict(item) -> dict:
    if isinstance(item, dict):
        return item
    if hasattr(item, "to_dict"):
        return item.to_dict()
    # SurfaceFinding / Cell e afins
    out = {}
    for field in ("module", "check", "severity", "title", "target",
                  "detail", "evidence", "remediation", "confidence",
                  "endpoint", "identity", "verdict", "status"):
        if hasattr(item, field):
            out[field] = getattr(item, field)
    return out


def priority_score(finding) -> float:
    data = _as_dict(finding)
    severity = data.get("severity") or (
        "alta" if data.get("verdict") == "vulnerable" else "info")
    score = SEVERITY_WEIGHT.get(severity, 0)
    score *= _CONFIDENCE_FACTOR.get(data.get("confidence", "confirmado"), 1.0)
    check = (data.get("check") or "").lower()
    if check.startswith("sqli"):
        score += 15
    score += _EXPLOIT_BONUS.get(check, 0)
    if check.startswith("cve-"):
        score += 5  # exploit público provável
    return round(score, 1)


def prioritize(findings, cells=None, surface=None) -> List[dict]:
    """Fila única ordenada por impacto: achados + células + superfície."""
    items: List[dict] = []
    for finding in sort_findings(list(findings or [])):
        data = _as_dict(finding)
        data.setdefault("origem", data.get("module", "suite"))
        items.append(data)
    for cell in cells or []:
        data = _as_dict(cell)
        if data.get("verdict") != "vulnerable":
            continue
        items.append({
            "module": "authz", "check": data.get("check", ""),
            "severity": "alta", "confidence": "confirmado",
            "title": f"{(data.get('check') or '').upper()} em "
                     f"{data.get('endpoint', '')}",
            "target": f"{data.get('endpoint', '')} × "
                      f"{data.get('identity', '')}",
            "detail": data.get("detail", ""), "origem": "authz"})
    for finding in surface or []:
        data = _as_dict(finding)
        data.setdefault("module", "surface")
        data.setdefault("target", "")
        data.setdefault("confidence", "confirmado")
        data["origem"] = "surface"
        items.append(data)
    # INFO (conteúdo protegido, banner etc.) fica no relatório completo,
    # mas não polui a fila de correção.
    items = [i for i in items if i.get("severity") != "info"]
    for item in items:
        item["score"] = priority_score(item)
        item["explicacao"] = explain(item.get("check", ""))
    items.sort(key=lambda i: (-i["score"], i.get("check", ""),
                              i.get("target", "")))
    for rank, item in enumerate(items, 1):
        item["prioridade"] = rank
    return items


def severity_counts(items) -> Dict[str, int]:
    counts = {name: 0 for name in ("critica", "alta", "media", "baixa",
                                   "info")}
    for item in items or []:
        severity = _as_dict(item).get("severity", "info")
        if severity in counts:
            counts[severity] += 1
    return counts


def executive_summary(grade: str, priorities: List[dict],
                      base_url: str = "") -> str:
    """Resumo executivo offline, direto, sem jargão desnecessário."""
    counts = severity_counts(priorities)
    total = len(priorities)
    alvo = f" em {base_url}" if base_url else ""
    if total == 0:
        return (f"Nota {grade}{alvo}: nenhum achado nesta execução. "
                "Mantenha a varredura no CI com baseline para travar "
                "regressões e repita após mudanças relevantes.")
    partes = [f"Nota {grade}{alvo}: {total} achado(s) — "
              f"{counts['critica']} crítico(s), {counts['alta']} alto(s), "
              f"{counts['media']} médio(s), {counts['baixa']} baixo(s)."]
    top = priorities[:3]
    if top:
        partes.append("Corrija primeiro: " + "; ".join(
            f"{i['prioridade']}. {i['title']}" for i in top) + ".")
    if counts["critica"] or counts["alta"]:
        partes.append(
            "Há risco explorável agora: trate os itens críticos/altos "
            "antes do próximo deploy e reteste com a mesma ferramenta "
            "(baseline + --only-regressions) para provar a correção.")
    else:
        partes.append(
            "Sem risco crítico/alto: agende os itens médios/baixos no "
            "próximo ciclo e trave o estado atual como baseline no CI.")
    return " ".join(partes)


# --------------------------------------------------------------------------
# LLM opcional (chave do próprio usuário)
# --------------------------------------------------------------------------

@dataclass
class AIConfig:
    provider: str            # openai | anthropic
    api_key: str
    model: str
    endpoint: str

    @classmethod
    def from_env(cls, env: Optional[dict] = None) -> Optional["AIConfig"]:
        env = os.environ if env is None else env
        endpoint = env.get("AUTHZ_MATRIX_AI_ENDPOINT", "")
        model = env.get("AUTHZ_MATRIX_AI_MODEL", "")
        if env.get("OPENAI_API_KEY"):
            return cls("openai", env["OPENAI_API_KEY"],
                       model or "gpt-4o-mini",
                       endpoint or "https://api.openai.com/v1/chat/completions")
        if env.get("ANTHROPIC_API_KEY"):
            return cls("anthropic", env["ANTHROPIC_API_KEY"],
                       model or "claude-3-5-haiku-latest",
                       endpoint or "https://api.anthropic.com/v1/messages")
        return None


def _llm_prompt(grade: str, priorities: List[dict], base_url: str) -> str:
    linhas = [
        "Você é um consultor sênior de AppSec. Escreva em português "
        "brasileiro, direto, para um gestor e um desenvolvedor.",
        f"Alvo: {base_url} · Nota da varredura: {grade}",
        "Achados priorizados (metadados redigidos):",
    ]
    for item in priorities[:15]:
        linhas.append(
            f"- [{item.get('severity')}] {item.get('title')} "
            f"({item.get('check')}) em {item.get('target')}: "
            f"{item.get('detail', '')[:200]}")
    linhas.append(
        "Entregue: 1) resumo executivo em até 5 linhas; 2) ordem de "
        "correção justificada por impacto real; 3) para os 3 primeiros, "
        "correção prática com exemplo curto de código. Não invente "
        "achados além dos listados.")
    return "\n".join(linhas)


def _default_transport(url: str, headers: dict, payload: dict,
                       timeout: float = 60.0) -> dict:
    request = urllib.request.Request(
        url, data=json.dumps(payload).encode("utf-8"), method="POST",
        headers={"Content-Type": "application/json", **headers})
    with urllib.request.urlopen(request, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def llm_summary(config: AIConfig, grade: str, priorities: List[dict],
                base_url: str = "",
                transport: Optional[Callable] = None) -> Optional[str]:
    """Resumo via LLM do usuário; None em qualquer erro (fallback offline)."""
    transport = transport or _default_transport
    prompt = _llm_prompt(grade, priorities, base_url)
    try:
        if config.provider == "anthropic":
            data = transport(
                config.endpoint,
                {"x-api-key": config.api_key,
                 "anthropic-version": "2023-06-01"},
                {"model": config.model, "max_tokens": 1500,
                 "messages": [{"role": "user", "content": prompt}]})
            blocks = data.get("content") or []
            text = "".join(b.get("text", "") for b in blocks
                           if isinstance(b, dict))
        else:  # openai e compatíveis
            data = transport(
                config.endpoint,
                {"Authorization": f"Bearer {config.api_key}"},
                {"model": config.model, "temperature": 0.2,
                 "messages": [{"role": "user", "content": prompt}]})
            choices = data.get("choices") or []
            text = (choices[0].get("message", {}).get("content", "")
                    if choices else "")
        text = (text or "").strip()
        return text or None
    except Exception:
        return None


def build_ai_report(grade: str, findings=None, cells=None, surface=None,
                    base_url: str = "", use_llm: bool = False,
                    env: Optional[dict] = None,
                    transport: Optional[Callable] = None) -> dict:
    """Relatório da camada de IA, serializável em JSON.

    Offline por padrão. Com ``use_llm=True`` e chave no ambiente, o
    resumo executivo vem do LLM do usuário; sem chave ou com erro,
    cai para a base local e diz isso em ``fonte``.
    """
    priorities = prioritize(findings, cells, surface)
    summary = executive_summary(grade, priorities, base_url)
    fonte = "base-local (offline)"
    if use_llm:
        config = AIConfig.from_env(env)
        if config is None:
            fonte = ("base-local (offline) — --ai pedido, mas nenhuma "
                     "chave OPENAI_API_KEY/ANTHROPIC_API_KEY no ambiente")
        else:
            text = llm_summary(config, grade, priorities, base_url,
                               transport=transport)
            if text:
                summary = text
                fonte = f"llm do usuário ({config.provider}/{config.model})"
            else:
                fonte = ("base-local (offline) — LLM indisponível, "
                         "fallback aplicado")
    return {
        "fonte": fonte,
        "resumo_executivo": summary,
        "contagem_severidade": severity_counts(priorities),
        "prioridades": [
            {key: item.get(key, "") for key in
             ("prioridade", "score", "module", "check", "severity",
              "confidence", "title", "target", "detail")}
            | {"explicacao": item["explicacao"]}
            for item in priorities
        ],
    }
