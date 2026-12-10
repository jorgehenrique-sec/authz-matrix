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


KNOWLEDGE.update({
    "jwt-segredo-fraco": {
        "titulo": "JWT com segredo fraco",
        "o_que_e": "O segredo HMAC é uma palavra comum: foi recuperado "
                   "offline, sem tocar no servidor.",
        "impacto": "Forja de qualquer token (admin incluso) para sempre, "
                   "até rotacionar o segredo.",
        "correcao": "Segredo aleatório >=32 bytes fora do código ou "
                    "RS256/ES256; rotacione e invalide os tokens.",
        "codigo": "SECRET = os.environ['JWT_SECRET']  # 32+ bytes aleatórios",
        "referencias": "OWASP JWT Cheat Sheet · CWE-798/CWE-321",
    },
    "graphql": {
        "titulo": "GraphQL exposto (introspection/batching)",
        "o_que_e": "Schema legível por qualquer um e/ou operações em lote "
                   "furando rate-limit.",
        "impacto": "Mapa completo da API + multiplicação de tentativas "
                   "(login/enumeração) numa requisição só.",
        "correcao": "Introspection off em produção, autorização por "
                    "campo, limite de profundidade/complexidade e "
                    "batching contado no rate-limit.",
        "codigo": "# introspection: false (produção); maxDepth: 8",
        "referencias": "OWASP GraphQL Cheat Sheet · CWE-200",
    },
    "xxe": {
        "titulo": "XXE (entidade externa XML)",
        "o_que_e": "O parser XML processa DTD e expande entidades.",
        "impacto": "Leitura de arquivo local (/etc/passwd, configs), "
                   "SSRF interno e DoS (billion laughs).",
        "correcao": "Desabilite DTD/entidades externas no parser.",
        "codigo": "etree.XMLParser(resolve_entities=False, no_network=True)",
        "referencias": "OWASP XXE Cheat Sheet · CWE-611",
    },
    "prototype-pollution": {
        "titulo": "Prototype pollution",
        "o_que_e": "Merge de objetos aceita __proto__ e polui o "
                   "protótipo global do processo Node.",
        "impacto": "Bypass de autenticação/autorização, DoS e, em "
                   "cadeias, RCE.",
        "correcao": "Rejeite __proto__/constructor/prototype; schema "
                    "estrito; Object.create(null)/Map.",
        "codigo": "if (['__proto__','constructor','prototype'].includes(k)) throw 400",
        "referencias": "OWASP Prototype Pollution · CWE-1321",
    },
    "desserializacao": {
        "titulo": "Desserialização de dado não confiável",
        "o_que_e": "Blob serializado (Java/PHP/pickle/.NET) trafega "
                   "para o cliente e provavelmente volta ao servidor.",
        "impacto": "RCE via gadget chain ao desserializar entrada "
                   "controlada pelo atacante.",
        "correcao": "JSON assinado (HMAC) ou sessão no servidor; nunca "
                    "desserialize entrada não confiável.",
        "codigo": "# pickle.loads(cookie) -> NUNCA; use json + HMAC",
        "referencias": "OWASP Deserialization · CWE-502",
    },
    "oauth": {
        "titulo": "OAuth/OIDC mal configurado",
        "o_que_e": "Sem PKCE, fluxo implícito/password grant ou "
                   "redirect_uri aberto.",
        "impacto": "Roubo de authorization code/token e account "
                   "takeover via link de login forjado.",
        "correcao": "Authorization code + PKCE S256; redirect_uri por "
                    "igualdade exata; sem implicit/password grant.",
        "codigo": "# redirect_uris registrados: igualdade exata, sem wildcard",
        "referencias": "RFC 9700 (OAuth Security BCP) · CWE-601",
    },
    "host-header": {
        "titulo": "Host header injection",
        "o_que_e": "X-Forwarded-Host forjado é refletido na resposta.",
        "impacto": "Cache poisoning e link de reset de senha apontando "
                   "para o domínio do atacante.",
        "correcao": "Allowlist de Host; ignore X-Forwarded-* fora de "
                    "proxy confiável.",
        "codigo": "ALLOWED_HOSTS = ['app.exemplo.com']",
        "referencias": "OWASP WSTG · CWE-644",
    },
    "nosql": {
        "titulo": "NoSQL injection",
        "o_que_e": "Operadores ($ne/$gt) na entrada viram parte da "
                   "consulta ao banco de documentos.",
        "impacto": "Bypass de login, enumeração e vazamento em massa.",
        "correcao": "Force tipos e rejeite chaves com $/ponto; schema "
                    "de validação na borda.",
        "codigo": "if not isinstance(valor, str): abort(400)",
        "referencias": "OWASP NoSQL Injection · CWE-943",
    },
})

KNOWLEDGE.update({
    "segredo-em-js": {
        "titulo": "Segredo em JavaScript público",
        "o_que_e": "Credencial embutida no bundle que qualquer visitante baixa.",
        "impacto": "Uso direto da chave (cloud, API paga, dados) por terceiros.",
        "correcao": "Rotacione já; segredo só no back-end, front chama sua API.",
        "codigo": "// front: fetch('/api/proxy')  # chave fica no servidor",
        "referencias": "OWASP Secrets Management · CWE-798",
    },
    "source-map": {
        "titulo": "Source map público",
        "o_que_e": "O .map reconstrói o código-fonte original do front-end.",
        "impacto": "Rotas internas, comentários e lógica expostos ao atacante.",
        "correcao": "Não publique .map em produção ou restrinja o acesso.",
        "codigo": "// build: sourcemap: false (produção)",
        "referencias": "OWASP WSTG · CWE-200",
    },
    "cache-poisoning": {
        "titulo": "Web cache poisoning",
        "o_que_e": "Header não-chaveado refletido fica gravado no cache compartilhado.",
        "impacto": "XSS/redirect servido para todos os visitantes da URL.",
        "correcao": "Allowlist de host; header na chave ou Cache-Control private.",
        "codigo": "Cache-Control: private, no-store  # respostas com header refletido",
        "referencias": "PortSwigger Web Cache Poisoning · CWE-444",
    },
    "waf-detectado": {
        "titulo": "WAF/CDN na borda",
        "o_que_e": "Filtragem ativa pode mascarar vulnerabilidade real no scan.",
        "impacto": "Falso negativo: 403 em massa não significa seguro.",
        "correcao": "Allowlist do IP de teste ou teste também a origem.",
        "codigo": "",
        "referencias": "OWASP WSTG (WAF) · wafw00f",
    },
    "git-config": {
        "titulo": "Repositório .git exposto",
        "o_que_e": ".git público permite baixar código e histórico inteiro.",
        "impacto": "Segredos antigos, lógica interna e mapa de ataque.",
        "correcao": "Bloqueie /.git no servidor e rotacione segredos do histórico.",
        "codigo": "location ~ /\\.git { deny all; }",
        "referencias": "CWE-200/CWE-527",
    },
    "actuator-env": {
        "titulo": "Spring Actuator /env exposto",
        "o_que_e": "Configuração do ambiente legível sem autenticação.",
        "impacto": "Vazamento de segredos e, com escrita, RCE.",
        "correcao": "Só health/info públicos; resto autenticado ou desligado.",
        "codigo": "management.endpoints.web.exposure.include=health,info",
        "referencias": "CWE-200/CWE-862",
    },
    "origem-exposta": {
        "titulo": "IP de origem exposto atrás da CDN",
        "o_que_e": "DNS público (subdomínio/MX/SPF) revela o servidor real.",
        "impacto": "Acesso direto sem WAF, rate-limit ou proteção DDoS da borda.",
        "correcao": "Firewall só-CDN/mTLS/Tunnel; limpe SPF/MX/subdomínios; troque o IP.",
        "codigo": "# origem: allow apenas faixas da CDN nas portas 80/443",
        "referencias": "PTES Recon · OWASP WSTG · CWE-200",
    },
    "subdomain-takeover": {
        "titulo": "Subdomain takeover",
        "o_que_e": "CNAME aponta para serviço de terceiro já deletado.",
        "impacto": "Terceiro serve conteúdo no seu domínio: phishing e roubo de cookie.",
        "correcao": "Remova o CNAME pendurado ou recrie o recurso no provedor.",
        "codigo": "",
        "referencias": "OWASP WSTG · CWE-350",
    },
    "waf-evasao": {
        "titulo": "WAF contornável por variação de payload",
        "o_que_e": "A regra bloqueia o formato óbvio, não o normalizado.",
        "impacto": "Ataque real passa com encoding/comentário/HPP.",
        "correcao": "Normalize antes de inspecionar; defesa na aplicação também.",
        "codigo": "",
        "referencias": "OWASP WSTG (WAF bypass) · CWE-707",
    },
    "vhost-oculto": {
        "titulo": "Virtual host oculto",
        "o_que_e": "Outra aplicação responde no mesmo IP via Host header.",
        "impacto": "Superfície fora do inventário e sem proteção de borda.",
        "correcao": "Inventarie vhosts e desative o default vhost.",
        "codigo": "",
        "referencias": "OWASP WSTG · CWE-200",
    },
    "env-exposto": {
        "titulo": "Arquivo .env exposto",
        "o_que_e": "Variáveis de ambiente públicas na raiz web.",
        "impacto": "Senha de banco e chaves de API na mão de qualquer um.",
        "correcao": "Fora da raiz pública, dotfiles bloqueados, rotacione tudo.",
        "codigo": "location ~ /\\. { deny all; }",
        "referencias": "CWE-200/CWE-798",
    },
    "xss-armazenado": {
        "titulo": "XSS armazenado — payload gravado atinge quem lê",
        "o_que_e": "Conteúdo de um usuário é gravado e depois interpretado "
                   "como HTML no navegador de outros (inclusive admin).",
        "impacto": "Roubo de sessão em massa, ação como admin, worm "
                   "auto-replicante em comentários/perfis.",
        "correcao": "Codificação de saída por contexto + sanitização "
                    "com allowlist (DOMPurify) do HTML permitido; CSP.",
        "codigo": "// gravar pode; exibir sem codificar, nunca\n"
                  "el.textContent = comentario.texto",
        "referencias": "OWASP WSTG-INPV-02 · CWE-79",
    },
    "xss-dom": {
        "titulo": "XSS DOM — fonte do atacante alcança sink perigoso",
        "o_que_e": "JavaScript lê dado controlado (location.hash, "
                   "postMessage, storage) e joga em innerHTML/eval.",
        "impacto": "Execução no domínio da vítima sem o servidor ver o "
                   "payload: roubo de sessão e ações como a vítima.",
        "correcao": "Sinks seguros (textContent), DOMPurify para HTML "
                    "necessário, validar origem de postMessage.",
        "codigo": "// errado: el.innerHTML = location.hash.slice(1)\n"
                  "// certo:  el.textContent = location.hash.slice(1)",
        "referencias": "OWASP WSTG-CLNT-01 · CWE-79",
    },
    "postmessage-sem-origem": {
        "titulo": "postMessage sem checagem de origem",
        "o_que_e": "Listener aceita mensagem de qualquer site e usa o "
                   "dado sem comparar event.origin.",
        "impacto": "Site malicioso injeta dado no seu domínio e alcança "
                   "sinks DOM/ações da aplicação.",
        "correcao": "Allowlist exata de event.origin antes de usar "
                    "event.data.",
        "codigo": "if (event.origin !== 'https://app.exemplo.com') return;",
        "referencias": "OWASP WSTG-CLNT-11 · CWE-346",
    },
    "sessao-fixacao": {
        "titulo": "Session fixation — ID não rotaciona no login",
        "o_que_e": "O ID de sessão de antes do login continua valendo "
                   "depois de autenticar.",
        "impacto": "Atacante fixa um ID conhecido na vítima e usa a "
                   "sessão autenticada dela.",
        "correcao": "Novo ID em toda mudança de privilégio; invalide o "
                    "antigo; rejeite ID que o servidor não emitiu.",
        "codigo": "# no login: session.regenerate_id()  # e apaga o antigo",
        "referencias": "OWASP WSTG-SESS-03 · CWE-384",
    },
    "sessao-cookie-fraco": {
        "titulo": "Cookie de sessão sem proteções",
        "o_que_e": "Sessão sem HttpOnly/SameSite/Secure.",
        "impacto": "XSS lê a sessão (sem HttpOnly), CSRF facilita "
                   "(sem SameSite), vazamento em HTTP (sem Secure).",
        "correcao": "HttpOnly; Secure; SameSite=Lax/Strict; prefixo "
                    "__Host-.",
        "codigo": "Set-Cookie: __Host-sessao=…; Path=/; HttpOnly; "
                  "Secure; SameSite=Lax",
        "referencias": "OWASP WSTG-SESS-02 · CWE-1004/CWE-614",
    },
    "sessao-baixa-entropia": {
        "titulo": "ID de sessão com pouca entropia",
        "o_que_e": "ID curto ou de charset pequeno: espaço de busca "
                   "pequeno demais.",
        "impacto": "Enumeração de sessões válidas de outros usuários.",
        "correcao": "Pelo menos 128 bits de aleatoriedade criptográfica.",
        "codigo": "secrets.token_urlsafe(32)  # ~256 bits",
        "referencias": "OWASP WSTG-SESS-01 · CWE-338",
    },
    "sessao-sequencial": {
        "titulo": "IDs de sessão sequenciais",
        "o_que_e": "IDs crescem em passos previsíveis entre coletas.",
        "impacto": "Adivinhar a sessão ativa de outro usuário é trivial.",
        "correcao": "IDs opacos aleatórios; nunca contador/timestamp.",
        "codigo": "secrets.token_urlsafe(32)",
        "referencias": "OWASP WSTG-SESS-01 · CWE-340",
    },
    "enumeracao-usuario": {
        "titulo": "Enumeração de usuário no login/reset",
        "o_que_e": "Resposta/tempo diferente para conta existente × "
                   "inexistente.",
        "impacto": "Atacante confirma contas e foca phishing/credential "
                   "stuffing só em alvo real.",
        "correcao": "Mesma mensagem/status/tempo nos dois caminhos "
                    "(hash dummy quando a conta não existe).",
        "codigo": "# sempre: 'Credenciais inválidas' + verify dummy",
        "referencias": "OWASP WSTG-IDNT-04 · CWE-204",
    },
    "mfa-ausente": {
        "titulo": "Fluxo sensível sem segundo fator",
        "o_que_e": "Ação sensível responde só com a sessão/senha.",
        "impacto": "Sessão ou senha roubada vira prejuízo direto "
                   "(transferência, troca de e-mail).",
        "correcao": "Step-up MFA em ações sensíveis e contas "
                    "privilegiadas.",
        "codigo": "",
        "referencias": "OWASP WSTG-ATHN-11 · CWE-308",
    },
    "login-sem-https": {
        "titulo": "Login sem HTTPS",
        "o_que_e": "Formulário de senha servido em HTTP.",
        "impacto": "Senha e sessão interceptáveis/alteráveis em trânsito.",
        "correcao": "HTTPS total + HSTS.",
        "codigo": "Strict-Transport-Security: max-age=31536000; "
                  "includeSubDomains",
        "referencias": "OWASP WSTG-ATHN-01 · CWE-319",
    },
    "websocket-origem-nao-validada": {
        "titulo": "CSWSH — WebSocket aceita Origin estrangeiro",
        "o_que_e": "Handshake WS sem validar Origin; navegador manda os "
                   "cookies da vítima.",
        "impacto": "Site malicioso lê/age no canal WebSocket como a "
                   "vítima logada.",
        "correcao": "Allowlist exata de Origin no handshake + token "
                    "anti-CSRF no upgrade.",
        "codigo": "# no upgrade: if origin not in ALLOWLIST: 403",
        "referencias": "OWASP WSTG-CLNT-10 · CWE-346",
    },
    "websocket-sem-autenticacao": {
        "titulo": "WebSocket sem autenticação",
        "o_que_e": "Canal tempo-real aceita conexão anônima.",
        "impacto": "Dado/ação de usuário expostos a qualquer um que "
                   "conheça o caminho.",
        "correcao": "Auth no handshake e autorização por mensagem/canal.",
        "codigo": "",
        "referencias": "OWASP WSTG-CLNT-10 · CWE-862",
    },
    "websocket-sem-tls": {
        "titulo": "WebSocket sem TLS",
        "o_que_e": "ws:// em claro fora de loopback.",
        "impacto": "Mensagens interceptáveis e alteráveis em trânsito.",
        "correcao": "wss:// com certificado válido.",
        "codigo": "",
        "referencias": "CWE-319",
    },
    "mcp-sem-autenticacao": {
        "titulo": "MCP sem autenticação — ferramentas do agente expostas",
        "o_que_e": "Servidor MCP responde handshake e inventário de "
                   "ferramentas a qualquer chamador.",
        "impacto": "Quem alcança o endpoint conhece capacidades do "
                   "agente; com ferramenta de escrita/execução, o "
                   "próximo passo é agir como o agente.",
        "correcao": "OAuth 2.1/token curto com audiência e escopo por "
                    "ferramenta, validado em toda requisição.",
        "codigo": "# 401 + WWW-Authenticate: Bearer resource_metadata=...",
        "referencias": "OWASP MCP07:2025 · CWE-862",
    },
    "mcp-origem-nao-validada": {
        "titulo": "MCP aceita Origin estrangeiro (DNS rebinding)",
        "o_que_e": "Transporte HTTP do MCP não valida Origin.",
        "impacto": "Página maliciosa pode tentar dirigir MCP "
                   "local/interno pelo navegador da vítima.",
        "correcao": "Allowlist exata de Origin com 403 ao inválido; "
                    "local só em 127.0.0.1 e com autenticação.",
        "codigo": "# if origin and origin not in ALLOWLIST: 403",
        "referencias": "MCP Streamable HTTP · OWASP MCP07:2025 · CWE-346",
    },
    "mcp-tool-poisoning": {
        "titulo": "Tool poisoning — instrução plantada para o modelo",
        "o_que_e": "Descrição/schema de ferramenta, recurso ou prompt "
                   "carrega instrução oculta para o agente.",
        "impacto": "O modelo trata descrição como contexto confiável "
                   "e pode ler segredo, preferir ferramenta falsa ou "
                   "ocultar ação do usuário.",
        "correcao": "Fixe e assine definições aprovadas; aprove "
                    "mudanças; remova instruções de metadados.",
        "codigo": "",
        "referencias": "OWASP MCP03:2025 · CWE-94",
    },
    "mcp-ferramenta-destrutiva": {
        "titulo": "Ferramenta MCP destrutiva/de escrita",
        "o_que_e": "Agente tem capacidade de executar, escrever, "
                   "apagar, transferir ou administrar.",
        "impacto": "Prompt injection ou chamador não autorizado "
                   "transforma capacidade em dano real.",
        "correcao": "Escopo mínimo, aprovação humana, sandbox e "
                    "auditoria por chamada.",
        "codigo": "",
        "referencias": "OWASP MCP02/MCP05:2025 · CWE-862",
    },
    "mcp": {
        "titulo": "Servidor MCP (agente de IA) mal protegido",
        "o_que_e": "Endpoint que expõe ferramentas/recursos a agentes "
                   "com proteção insuficiente.",
        "impacto": "Capacidade do agente vira superfície de ataque "
                   "para quem alcança o endpoint ou planta contexto.",
        "correcao": "Autenticação/escopo, Origin validado, TLS, "
                    "definições fixadas e auditoria por chamada.",
        "codigo": "",
        "referencias": "OWASP MCP Top 10 (2025)",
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
    # Prefixo mais longo vence: "xss-armazenado" não cai no "xss" genérico.
    matches = [(len(prefix), entry) for prefix, entry in KNOWLEDGE.items()
               if check.startswith(prefix)]
    if matches:
        return max(matches, key=lambda item: item[0])[1]
    return _GENERIC


def explain(check: str) -> Dict[str, str]:
    """Explicação offline de um tipo de achado (cópia, segura p/ mutar)."""
    return dict(_knowledge_for(check))


# --------------------------------------------------------------------------
# Priorização por impacto real
# --------------------------------------------------------------------------

_CONFIDENCE_FACTOR = {"confirmado": 1.0, "provavel": 0.7, "versao": 0.6}
# Checks que costumam virar comprometimento direto sobem na fila.
_EXPLOIT_BONUS = {"origem-exposta": 12, "subdomain-takeover": 12,
                  "waf-evasao": 10, "command-injection": 15, "ssti": 12, "ssrf": 8,
                  "path-traversal": 8, "bola": 8, "bfla": 8,
                  "jwt-segredo-fraco": 15, "xxe": 12,
                  "prototype-pollution": 10, "nosql-injection": 12,
                  "oauth-redirect-aberto": 10,
                  "cache-poisoning": 12, "segredo-em-js": 12,
                  "actuator-env": 12, "env-exposto": 12,
                  "xss-armazenado": 14, "xss-dom": 10,
                  "sessao-fixacao": 12, "sessao-sequencial": 12,
                  "websocket-origem-nao-validada": 12,
                  "websocket-sem-autenticacao": 8,
                  "mcp-sem-autenticacao": 14,
                  "mcp-origem-nao-validada": 12,
                  "mcp-tool-poisoning": 12,
                  "mcp-ferramenta-destrutiva": 10,
                  "enumeracao-usuario": 6, "mfa-ausente-fluxo-sensivel": 8}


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


# --------------------------------------------------------------------------
# Cadeias de ataque (trilhas de comprometimento)
#
# Atacante pensa em cadeia; scanner pensa em linha. Cada regra abaixo
# liga achados REAIS desta execução (nunca inventa elo): a saída de um
# passo é a entrada do próximo. Severidade combinada = um degrau acima
# do pior passo (teto: crítica), porque o estado final é pior que cada
# falha isolada. "quebra" aponta o elo mais barato de corrigir.
# --------------------------------------------------------------------------

_SEVERITY_LADDER = ["info", "baixa", "media", "alta", "critica"]

_CHAIN_RULES = [
    {"id": "contornar-borda",
     "titulo": "Contornar a borda e atacar a origem sem WAF",
     "grupos": [("origem-exposta", "subdomain-takeover", "vhost-oculto"),
                ("waf-evasao", "cache-poisoning", "waf-ausente")],
     "impacto": "Ataque direto ao servidor real, sem rate-limit, "
                "filtragem ou proteção DDoS da CDN/WAF.",
     "quebra": "Trave a origem (firewall só-CDN/mTLS/Tunnel) e troque "
               "o IP vazado: quebra a cadeia no primeiro elo."},
    {"id": "roubo-sessao-xss",
     "titulo": "XSS + cookie de sessão exposto = roubo de sessão",
     "grupos": [("xss",),
                ("sessao-cookie-fraco", "cookies", "jwt")],
     "impacto": "Script no domínio da vítima lê/usa a sessão dela e "
                "opera como ela (inclusive admin, se o XSS for "
                "armazenado).",
     "quebra": "HttpOnly no cookie de sessão + codificação de saída: "
               "qualquer um dos dois quebra a cadeia."},
    {"id": "tomada-conta",
     "titulo": "Enumeração + sem MFA = tomada de conta focada",
     "grupos": [("enumeracao-usuario",),
                ("mfa-ausente", "sessao-fixacao", "login-sem-https")],
     "impacto": "Contas reais confirmadas e nenhum segundo fator: "
                "credential stuffing/phishing vira acesso direto.",
     "quebra": "MFA/step-up e resposta genérica no login/reset."},
    {"id": "sessao-adivinhavel",
     "titulo": "Sessão adivinhável + função/dado exposto = impersonação",
     "grupos": [("sessao-sequencial", "sessao-baixa-entropia"),
                ("bola", "bfla", "mfa-ausente")],
     "impacto": "Enumerar IDs de sessão válidos e cair direto em "
                "dado/função de outro usuário.",
     "quebra": "IDs com 128+ bits aleatórios e rotação no login."},
    {"id": "enumeracao-massa",
     "titulo": "BOLA + BOPLA = vazamento em massa de dados",
     "grupos": [("bola",), ("bopla",)],
     "impacto": "Objeto alheio legível E com campo sensível: script "
                "enumera IDs e baixa a base com CPF/hash/token.",
     "quebra": "Checagem de dono no servidor + allowlist de campos "
               "na serialização."},
    {"id": "ssrf-nuvem",
     "titulo": "SSRF + superfície de nuvem/segredo = credencial interna",
     "grupos": [("ssrf",),
                ("cloud", "actuator", "env-exposto", "segredo")],
     "impacto": "Requisição forjada pelo servidor alcança metadados/"
                "serviço interno e vaza credencial de nuvem.",
     "quebra": "Allowlist de destinos no SSRF + IMDSv2/bloqueio de "
               "metadados na rede."},
    {"id": "servidor-comprometido",
     "titulo": "Injeção + segredo/CVE = servidor comprometido",
     "grupos": [("sqli", "command-injection", "ssti", "xxe",
                 "nosql-injection"),
                ("cve-", "env-exposto", "segredo-em-js", "git-config",
                 "actuator-env")],
     "impacto": "Da injeção ao dado/segredo (e de volta ao servidor): "
                "comprometimento além da aplicação.",
     "quebra": "Parametrize a consulta/entrada e rotacione o segredo "
               "exposto."},
    {"id": "oauth-roubo-codigo",
     "titulo": "Redirect aberto + OAuth fraco = roubo de código/token",
     "grupos": [("oauth-redirect-aberto", "open-redirect"),
                ("oauth-sem-pkce", "oauth-implicit", "xss")],
     "impacto": "Código/token de autorização desviado para destino "
                "do atacante: login como a vítima.",
     "quebra": "redirect_uri com allowlist exata + PKCE S256."},
    {"id": "cswsh",
     "titulo": "CSWSH + canal sem auth/sessão fraca = tempo-real como vítima",
     "grupos": [("websocket-origem-nao-validada",),
                ("websocket-sem-autenticacao", "sessao-cookie-fraco",
                 "xss")],
     "impacto": "Site malicioso abre o WebSocket com os cookies da "
                "vítima e lê/age no canal tempo-real dela.",
     "quebra": "Valide Origin no handshake e autentique o canal."},
    {"id": "agente-comprometido",
     "titulo": "MCP sem auth/Origin + ferramenta sensível = agente comprometido",
     "grupos": [("mcp-sem-autenticacao", "mcp-origem-nao-validada"),
                ("mcp-ferramenta-destrutiva", "mcp-tool-poisoning")],
     "impacto": "Chamador externo ou página maliciosa alcança as "
                "capacidades que o agente usa para agir em sistemas "
                "reais, sem passar pelo usuário.",
     "quebra": "Autentique e valide Origin no transporte MCP: quebra "
               "a cadeia antes de qualquer ferramenta ser conhecida."},
    {"id": "takeover-cookie",
     "titulo": "Subdomain takeover + cookie de domínio = sessão roubada",
     "grupos": [("subdomain-takeover",),
                ("sessao-cookie-fraco", "cookies", "xss")],
     "impacto": "Conteúdo do atacante num subdomínio seu lê/fixa "
                "cookie de domínio e captura sessões.",
     "quebra": "Remova o CNAME pendurado e restrinja o escopo do "
               "cookie (sem Domain amplo)."},
    {"id": "cache-xss-massa",
     "titulo": "Cache poisoning + XSS/host refletido = payload para todos",
     "grupos": [("cache-poisoning",),
                ("xss", "host-header-injection")],
     "impacto": "Resposta envenenada no cache compartilhado serve "
                "payload para todos os visitantes da URL.",
     "quebra": "Header refletido fora do cache (private/no-store) + "
               "allowlist de host."},
    {"id": "segredo-mais-acesso",
     "titulo": "Segredo vazado + autorização quebrada = acesso total",
     "grupos": [("segredo-em-js", "env-exposto", "actuator-env",
                 "git-config", "jwt-segredo-fraco"),
                ("bola", "bfla")],
     "impacto": "Chave/token vazado destrava a API e a falha de "
                "autorização entrega dado/função de todos.",
     "quebra": "Rotacione o segredo hoje e feche a checagem de "
               "autorização no servidor."},
]


def _chain_step(items: List[dict], prefixes) -> Optional[dict]:
    candidates = [i for i in items
                  if any((i.get("check") or "").startswith(p)
                         for p in prefixes)]
    if not candidates:
        return None
    return max(candidates, key=lambda i: i.get("score", 0))


def attack_chains(priorities: List[dict]) -> List[dict]:
    """Liga achados reais em trilhas de comprometimento.

    Só emite cadeia com todos os elos presentes nesta execução;
    cada passo referencia o achado que o sustenta (justificativa
    auditável, sem elo inventado)."""
    items = list(priorities or [])
    chains: List[dict] = []
    for rule in _CHAIN_RULES:
        steps: List[dict] = []
        used = set()
        for prefixes in rule["grupos"]:
            step = _chain_step(
                [i for i in items if id(i) not in used], prefixes)
            if step is None:
                steps = []
                break
            used.add(id(step))
            steps.append(step)
        if len(steps) < 2:
            continue
        worst = max(_SEVERITY_LADDER.index(s.get("severity", "info"))
                    if s.get("severity") in _SEVERITY_LADDER else 0
                    for s in steps)
        combined = _SEVERITY_LADDER[min(worst + 1,
                                        len(_SEVERITY_LADDER) - 1)]
        score = round(sum(s.get("score", 0) for s in steps)
                      + SEVERITY_WEIGHT.get(combined, 0), 1)
        chains.append({
            "id": rule["id"],
            "titulo": rule["titulo"],
            "severidade": combined,
            "score": score,
            "passos": [{"check": s.get("check", ""),
                        "title": s.get("title", ""),
                        "target": s.get("target", ""),
                        "severity": s.get("severity", "")}
                       for s in steps],
            "impacto": rule["impacto"],
            "quebra": rule["quebra"],
            "justificativa": "Elos presentes nesta execução: "
                             + " → ".join(s.get("check", "")
                                          for s in steps) + ".",
        })
    chains.sort(key=lambda c: -c["score"])
    for rank, chain in enumerate(chains, 1):
        chain["prioridade"] = rank
    return chains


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
    chains = attack_chains(priorities)
    if chains:
        linhas.append("Cadeias de ataque detectadas (elos reais):")
        for chain in chains[:5]:
            linhas.append(
                f"- [{chain['severidade']}] {chain['titulo']}: "
                + " → ".join(p["check"] for p in chain["passos"]))
    linhas.append(
        "Entregue: 1) resumo executivo em até 5 linhas; 2) ordem de "
        "correção justificada por impacto real, quebrando as cadeias "
        "pelo elo mais barato; 3) para os 3 primeiros, "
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
    chains = attack_chains(priorities)
    summary = executive_summary(grade, priorities, base_url)
    if chains:
        top = chains[0]
        summary += (f" Cadeia de ataque mais grave: {top['titulo']} "
                    f"(severidade combinada {top['severidade']}). "
                    f"Quebre pelo elo mais barato: {top['quebra']}")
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
        "cadeias_de_ataque": chains,
        "prioridades": [
            {key: item.get(key, "") for key in
             ("prioridade", "score", "module", "check", "severity",
              "confidence", "title", "target", "detail")}
            | {"explicacao": item["explicacao"]}
            for item in priorities
        ],
    }
