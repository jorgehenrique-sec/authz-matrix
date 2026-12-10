# 🛡️ authz-matrix

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![Dependências](https://img.shields.io/badge/dependências-zero-success)
![Testes](https://img.shields.io/badge/testes-198%20passando-success)
![Licença](https://img.shields.io/badge/licença-MIT-green)
![OWASP](https://img.shields.io/badge/OWASP-API%20%2B%20Web%20Top%2010-orange)
![IA](https://img.shields.io/badge/IA-embutida%20(offline)-purple)

**A suíte de pentest autorizado em português que explica o que achou.**
Um comando roda **crawler + endpoints JS**, autorização de API,
**autenticação/sessão**, **XSS armazenado/DOM**, **WebSocket**, **MCP (agentes de IA)**, recon
estilo nmap, injeção, fuzzing, **caçador de falhas novas**, checks
avançados (JWT/GraphQL/XXE/OAuth/NoSQL), **templates declarativos**,
**origem atrás de CDN/WAF**, CVEs conhecidas e superfície web/nuvem — e a
**IA embutida** prioriza por impacto real, **encadeia os achados em
trilhas de comprometimento**, explica cada um em linguagem simples e
sugere a correção com exemplo de código. Sem dependências, sem conta,
sem enviar seus dados para ninguém.

![Demonstração](docs/demo.svg)

```bash
authz-matrix scan https://api.exemplo.com --authorized --scope escopo.json
# → dashboard + relatorio.md + relatorio.html + relatorio.sarif
```

> A pergunta que ela responde: *"o que um atacante consegue fazer no meu
> sistema hoje, o que eu corrijo primeiro — e isso mudou desde a última vez?"*

## Por que ela é diferente

| | Ferramentas comuns | authz-matrix |
|---|---|---|
| Saída | Lista crua de alertas | **Nota A–F + ordem de correção por impacto**, explicação e código de correção por achado |
| Falha nova | Só assinaturas conhecidas | **Caçador de falhas novas**: fuzzing inteligente com corpus evolutivo, diferencial entre papéis e hipóteses de lógica de negócio |
| Risco real | Cada alerta isolado | **⛓️ Cadeias de ataque**: achados ligados em trilha (XSS + cookie fraco = roubo de sessão), com o elo mais barato para quebrar |
| IA | Nenhuma, ou nuvem paga | **Embutida e offline** (base local); LLM opcional com a **sua** chave |
| Uso | Flags e config complexos | **Um comando** (`scan`), **wizard guiado** (`wizard`) ou config completa |
| Segurança de uso | `--force` e boa sorte | **Escopo declarado** com recusa fora de escopo, tetos duros, modo seguro padrão e **log de auditoria** |
| Idioma | Inglês | Português, do terminal ao relatório |

## 🤖 IA embutida

- **Offline por padrão** — base local de conhecimento por tipo de achado:
  o que é, impacto real, correção com exemplo de código, referências
  OWASP/CWE. Resumo executivo e fila de correção gerados na máquina.
- **LLM do próprio usuário (opcional)** — `--ai` com `OPENAI_API_KEY` ou
  `ANTHROPIC_API_KEY` no ambiente (endpoint/modelo configuráveis via
  `AUTHZ_MATRIX_AI_ENDPOINT`/`AUTHZ_MATRIX_AI_MODEL`). Só metadados
  redigidos são enviados; evidência nunca sai da máquina. Sem chave ou
  com erro, cai para o modo offline e avisa no relatório.
- **Cadeias de ataque** — regras auditáveis ligam achados reais desta
  execução (nunca elo inventado): severidade combinada, impacto final e
  o elo mais barato de corrigir. Atacante pensa em cadeia; a ferramenta
  também.
- `--no-ai` desliga a camada inteira.

## 🕵️ Caçador de falhas novas (`hunter`)

Não procura falha conhecida — procura **comportamento inesperado**:

1. **Fuzzing inteligente** — muta entradas-semente (tipo, limite,
   encoding, estrutura JSON) monitorando anomalia: status novo, 500,
   stack trace, tempo/tamanho divergentes. Entrada com assinatura de
   resposta nova entra no **corpus** e é mutada de novo.
2. **Análise diferencial** — mesma entrada entre anônimo/usuário/admin;
   conteúdo sensível vazando para quem não deveria é candidato.
3. **Hipóteses de lógica de negócio** — valor negativo/zero, ID
   sequencial enumerável, troca de tenant; e, só no modo agressivo com
   alvo declarado, reuso de cupom/token e race condition leve.
4. **Triagem automática** — replay de confirmação antes de virar achado
   confirmado; severidade/confiança classificadas, evidência redigida.

## Módulos

| Módulo | O que faz |
|---|---|
| **authz** | Matriz multi-identidade (dono/outra conta/admin/anônimo) × endpoints: **BOLA**, **BFLA** e **BOPLA** (OWASP API Top 10), detector de enforcement, normalização de conteúdo volátil, matchers e replay |
| **authn** | **Autenticação/sessão** (WSTG-ATHN/SESS): cookie de sessão fraco, entropia/sequência de ID, **session fixation**, **enumeração de usuário** (login/reset, 2 tentativas — sem brute force), **MFA ausente** em fluxo sensível, login sem HTTPS |
| **xss** | **XSS armazenado** (marcador inerte em alvo declarado + releitura) e **XSS DOM** (análise fonte→sink do JS, `postMessage` sem checagem de origem) |
| **websocket** | Cliente WS próprio (RFC 6455): handshake sem autenticação, **CSWSH** (Origin estrangeiro aceito), sem TLS, eco/erro com stack |
| **mcp** | **Agentes de IA (Model Context Protocol)**, somente leitura — nunca chama `tools/call`: servidor **sem autenticação**, **Origin** estrangeiro aceito (DNS rebinding), **tool poisoning** em descrição/schema, segredo em metadados, ferramenta destrutiva/de execução, nome duplicado (shadowing), schema permissivo e HTTP sem TLS (OWASP MCP Top 10) |
| **recon** | Port scan TCP próprio (princípio do `nmap -sT`), banner, fingerprint de versão, exposição arriscada (Docker, Redis, SMB, RDP). `--use-nmap` opcional |
| **injection** | **XSS** refletido, **SQLi** (erro/booleano/tempo), **SSTI**, **path traversal**, **open redirect**, **SSRF** (allowlist do operador), **command injection**, **CRLF** |
| **advanced** | **JWT** com segredo fraco (quebra offline), **GraphQL** (introspection/batching/sugestões), **XXE**, **prototype pollution**, **desserialização** (detecção passiva), **OAuth/OIDC** mal configurado + `redirect_uri` aberto, **host-header**, **NoSQL injection** |
| **fuzz** | Descoberta de conteúdo (`.git`, `.env`, backups, actuator...) anti catch-all/SPA + parâmetros ocultos, **paralela** (`--workers`) sob teto de req/s |
| **hunter** | Caçador de falhas novas (acima) |
| **cve** | Base local com **299 CVEs** curadas (Log4Shell, regreSSHion, EternalBlue, Grafana, GitLab...) e **verificação segura** — nunca dispara exploit. Faixas por branch + marcação **CISA KEV** (`update-cve-db`) |
| **crawl** | Spider same-origin (links, formulários GET, robots/sitemap) + **extração de endpoints de JS** (fetch/axios/WebSocket), segredo em bundle e source map público; endpoints com parâmetros alimentam injection/hunter |
| **templates** | Checks declarativos JSON estilo Nuclei (12 embutidos, `--templates arquivo|dir`, `--template-tags`): matchers de conteúdo, somente GET/HEAD, sem header de credencial |
| **origin** | **IP de origem atrás de CDN/WAF** (subdomínios candidatos, MX/SPF, SANs, faixas Cloudflare/Fastly/CloudFront, wildcard, score), **subdomain takeover** e inventário DNS — passivo, sem conectar no candidato |
| **evasion** | **Evasão controlada de WAF** (variações de encoding/case/comentário SQL/HPP/unicode de prova) + **virtual host discovery** |
| **edge** | Fingerprint de **WAF/CDN** (preflight + sonda), **backoff adaptativo** em 429/503/Retry-After e **cache poisoning** com prova segura (cache-buster único + confirmação limpa) |
| **surface** | Headers, cookies, CORS, JWT fraco, exposição, banner/stack trace, métodos, TLS, metadados de nuvem |

Técnicas consagradas (Burp Autorize/AuthMatrix, ZAP, Nuclei, ffuf, nmap,
fuzzers de cobertura), reimplementadas do zero — sem código de terceiros.

## Instalação

```bash
git clone https://github.com/jorgehenrique-sec/authz-matrix
cd authz-matrix
pip install .          # comando authz-matrix no PATH
# ou sem instalar:
python3 -m authz_matrix --help
# ou Docker:
docker build -t authz-matrix . && docker run --rm authz-matrix --help
# completions de shell (bash/zsh/fish):
authz-matrix completion bash >> ~/.bashrc
```

## Uso

### Um comando só

```bash
authz-matrix scan https://api.exemplo.com --authorized
authz-matrix scan "https://app.exemplo/busca?q=teste" --authorized --fast
authz-matrix scan https://app.exemplo --authorized --crawl-depth 3 --template-tags exposicao,api
authz-matrix scan https://api.exemplo.com --authorized --ai   # resumo via seu LLM
```

Roda todos os módulos com defaults inteligentes, mostra o dashboard
(cores, nota, severidades, top correções, resumo da IA) e grava
`relatorio.md` + `relatorio.html` (dashboard com gráficos, filtros por
severidade, tema escuro e versão imprimível) + `relatorio.sarif`
(SARIF 2.1.0 para o GitHub Code Scanning — exemplo de Action em
[`examples/github-action-scan.yml`](examples/github-action-scan.yml)).

### Wizard guiado (zero arquivo)

```bash
authz-matrix wizard
# 1) URL do alvo?  2) Você tem autorização?  3) Modo?  4) Endpoint {id}?
```

### Escopo declarado (recomendado)

```bash
authz-matrix --init-scope escopo.json   # gera o modelo
# edite: operator, authorization_ref, targets, expires, tetos
authz-matrix --sign-scope escopo.json   # checksum de integridade
authz-matrix scan https://api.exemplo.com --authorized --scope escopo.json
```

Alvo fora do escopo, autorização vencida, módulo não permitido ou
`--aggressive` sem permissão são **recusados antes de qualquer
requisição** — e a recusa entra no log de auditoria.

### Demo local em 1 minuto

Aplicação de laboratório propositalmente vulnerável, incluindo falhas de
lógica plantadas para o caçador (preço negativo, cupom reutilizável,
estoque com race, pedido sequencial):

```bash
python3 examples/demo_api.py &          # 127.0.0.1:8765
authz-matrix scan "http://127.0.0.1:8765/api/loja/preco?quantidade=2" \
  --authorized --yes
```

Saída real (trecho):

```
  Alvo: http://127.0.0.1:8765

╔═══════════════╗
║  NOTA:  F     ║
╚═══════════════╝

Achados por severidade
  CRÍTICA   4  █████
  ALTA      5  ███████
  MÉDIA     4  █████
  BAIXA     5  ███████

Corrija primeiro (top 8)
   1. CRÍTICA Conteúdo descoberto: /.env
   2. CRÍTICA Conteúdo descoberto: /backup.zip
   3. CRÍTICA CVE-2021-41773 — Apache httpd 2.4.49 (path traversal/RCE)
   ...
   8. ALTA    Valor negativo aceito em /api/loja/preco (quantidade)
```

### Configuração completa / CI

A config JSON define identidades/endpoints da matriz e as seções da suíte
(`recon`, `injection`, `advanced`, `fuzz`, `hunter` com
`targets`/`logic`, `cve`).
Credenciais só em variáveis de ambiente. Veja
[`examples/config-suite.exemplo.json`](examples/config-suite.exemplo.json).
Gera config de OpenAPI 3: `--from-openapi spec.json --owner-id 1001`.

```bash
authz-matrix --config config.json --authorized --modules all \
  --baseline-out baseline.json                 # grava o estado atual
authz-matrix --config config.json --authorized --modules all \
  --baseline baseline.json --only-regressions  # exit 1 só se surgir achado novo
```

Exit codes: `0` limpo/sem regressão · `1` achados ou regressão ·
`2` erro de uso, falta do `--authorized` ou recusa de escopo.

## 🔒 Salvaguardas (uso responsável)

Ferramenta poderosa exige proteção visível — **sem backdoor nem senha
secreta embutida** (segredo em código aberto é extraível e destruiria a
confiança). O modelo é:

- `--authorized` obrigatório + confirmação de escopo no terminal;
- **arquivo de escopo declarado** pelo operador (alvos, validade,
  módulos, tetos) com checksum de integridade e **recusa fora de escopo**;
- **tetos duros** no código: taxa/volume máximos, um host por execução,
  sem CIDR, metadados de nuvem nunca são alvo direto;
- **modo seguro por padrão**: payloads de prova, somente leitura;
  reuso/race só com `--aggressive` + escopo que permita + alvo declarado;
- **log de auditoria local** JSONL (`~/.authz-matrix/audit.log`) de cada
  execução e recusa — sem credenciais nem evidência;
- evidência sempre redigida; credenciais só em variáveis de ambiente.

Detalhes em [SECURITY.md](SECURITY.md). Uso sem autorização pode ser
crime e é responsabilidade exclusiva do operador.

## Limites honestos

- Sem brute force, DoS, exploração destrutiva, persistência ou shell
  reverso. Payloads são de **prova**.
- CVE é "versão afetada detectada" (backport pode já ter corrigido).
- XSS armazenado só em alvo declarado na config (gravar é efeito
  colateral); DOM é análise estática fonte→sink — sem browser headless,
  execução pede confirmação manual.
- O caçador gera **candidatos** triados por replay — causa raiz de
  anomalia pede confirmação humana.
- Crawler sem browser headless: SPA que só monta rota executando JS
  pode esconder endpoints (o JS crawl cobre fetch/axios/strings).
- Request smuggling/desync e HTTP/2 não são testados: detecção ativa
  arrisca envenenar conexão de terceiros; fica para teste manual
  dedicado (Burp HTTP Request Smuggler) em janela combinada.
- A IA offline explica e prioriza; não substitui o julgamento do
  pentester. O LLM opcional pode errar — o relatório diz a fonte.

## Testes

```bash
python3 -m unittest discover -s tests   # 198 testes
```

Unitários por módulo + integração real contra a demo, incluindo falso
positivo (enforcement HTTP 200, encoding correto, catch-all de SPA,
controle seguro do caçador), falso negativo (conteúdo volátil, campo
sensível aninhado), IA com LLM mockado e fallback, wizard scriptado e
recusa de escopo auditada.

English summary: [README.en.md](README.en.md) · Histórico:
[CHANGELOG.md](CHANGELOG.md) · Guia rápido:
[docs/GUIA-RAPIDO.md](docs/GUIA-RAPIDO.md) · Arquitetura:
[docs/ARQUITETURA.md](docs/ARQUITETURA.md) · Método:
[docs/METODOLOGIA.md](docs/METODOLOGIA.md)

## Autor

Jorge Henrique Moreira e Silva — pentester/AppSec, Brasília/DF.
[LinkedIn](https://www.linkedin.com/in/jorge-henrique-moreira-e-silva) ·
[GitHub](https://github.com/jorgehenrique-sec)

Uso apenas em sistemas próprios ou com autorização expressa — veja
[SECURITY.md](SECURITY.md). Licença MIT.
