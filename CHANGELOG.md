# Changelog

## 2.7.0 — 2026-12-10

Agentes de IA entram no escopo — novo módulo **`mcp`** (Model Context
Protocol), a superfície que cresce mais rápido e que scanner web
tradicional não enxerga (OWASP MCP Top 10; transporte Streamable HTTP):

- **Somente leitura por construção**: chama apenas
  `initialize`/`server/discover`, `tools/list`, `resources/list` e
  `prompts/list` — **nunca** `tools/call`, `resources/read` ou
  `prompts/get`. JSON puro e SSE; sessão MCP reutilizada sem vazar
  para o relatório; teto de 4 caminhos (`suite.mcp.paths`).
- **Sem autenticação** (severidade sobe com ferramenta destrutiva/de
  execução), **Origin estrangeiro aceito** (DNS rebinding), HTTP sem
  TLS, protocolo legado e 401 sem desafio OAuth. Com identidade
  declarada, audita metadados de servidor protegido sem marcá-lo
  como aberto.
- **Tool poisoning** (instrução oculta, unicode invisível, leitura de
  arquivo sensível, exfiltração), **segredo em metadados** (só o
  rótulo vai ao relatório), **ferramenta destrutiva/de execução**,
  **nome duplicado** (shadowing) e **schema permissivo** em parâmetro
  de comando/caminho/URL/consulta.
- IA embutida explica os achados MCP e ganhou a cadeia
  "agente comprometido" (sem auth/Origin + ferramenta sensível).
  Demo ganhou `/mcp` vulnerável × `/mcp-seguro` (auth + Origin).
- Correção: `headers={}` explícito na CLI não herda mais a
  credencial da primeira identidade — teste "sem autenticação"
  agora é anônimo de verdade em todos os módulos.
- 198 testes (14 novos).

## 2.6.0 — 2026-12-09

Autenticação, XSS completo, tempo-real e encadeamento — método
estudado nas referências consagradas (OWASP WSTG, PortSwigger,
práticas Burp/ZAP/Nuclei) e reimplementado com identidade própria
(docs/METODOLOGIA.md):

- **`authn`** (WSTG-ATHN/SESS): cookie de sessão fraco, entropia e
  sequência de ID (versão leve da ideia do Sequencer), **session
  fixation** com prova completa via conta de teste declarada,
  **enumeração de usuário** em login/reset com 2 tentativas (sem
  brute force), **MFA ausente** em fluxo sensível, login sem HTTPS,
  autocomplete. Credencial só por variável de ambiente.
- **`xss`**: **armazenado** com marcador inerte em alvo declarado +
  releitura (cleanup opcional) e **DOM** por análise fonte→sink do
  HTML/JS same-origin, incluindo `postMessage` sem checagem de origem.
- **`websocket`**: cliente RFC 6455 próprio — handshake sem
  autenticação, **CSWSH** (Origin estrangeiro aceito), sem TLS,
  eco/erro; tetos duros e orçamento compartilhado.
- **IA: cadeias de ataque** — 12 regras auditáveis ligam achados
  reais em trilhas de comprometimento (severidade combinada,
  justificativa por elo, elo mais barato para quebrar), no resumo,
  Markdown, HTML, JSON e prompt do LLM opcional.
- **Organização**: docs/GUIA-RAPIDO.md, docs/ARQUITETURA.md e
  docs/METODOLOGIA.md; relatório ganhou as seções que faltavam
  (origin/evasion) e dedupe entre módulos; explicação da IA por
  prefixo mais longo. Demo ganhou login/comentários/DOM/WS
  vulnerável × seguro. 184 testes.

## 2.5.0 — 2026-12-09

Estratégia de pentest profissional (PTES/OWASP WSTG) aplicada à borda:

- **`origin`**: descoberta de **IP de origem atrás de CDN/WAF** —
  cliente DNS próprio (zero dependências), ~60 subdomínios candidatos
  (mail/ftp/dev/direct/origin…), MX/SPF/TXT, SANs do certificado,
  comparação com faixas públicas Cloudflare/Fastly/CloudFront/Sucuri,
  detecção de wildcard e score por fonte. Nenhuma conexão ao IP
  candidato. Inclui **subdomain takeover** (30 serviços, fingerprint
  de confirmação) e inventário de subdomínios.
- **`evasion`**: **evasão controlada de WAF** — payload direto vs.
  variações de prova (double encoding, unicode overlong, case, SVG,
  comentário SQL, whitespace, HPP, null byte, entidade HTML),
  relatando o que passou pela borda; **virtual host discovery** via
  Host header.
- IA embutida explica origem/takeover/evasão/vhost; demo ganhou WAF
  ingênuo (bloqueia só o óbvio) e vhost admin plantados. 159 testes.

## 2.4.0 — 2026-12-09

Pesquisa em ferramentas consagradas (katana/Nuclei/httpx, ZAP, Burp/
PortSwigger, Dalfox/wafw00f) -> três módulos novos:

- **`crawl`**: spider same-origin (links, formulários GET sem submeter,
  robots/sitemap, tetos de páginas/profundidade, rotas destrutivas
  ignoradas) + extração de endpoints de JS (fetch/axios/WebSocket),
  segredo provável em bundle (só o tipo vai ao relatório) e source map
  público. Endpoints com parâmetros alimentam injection/hunter.
- **`templates`**: checks declarativos JSON estilo Nuclei — 12
  embutidos com matchers de conteúdo (menos falso positivo que status
  200), templates próprios via `--templates arquivo|dir`, filtro
  `--template-tags`; validação recusa escrita, host externo e header
  de credencial (extensível sem executar código de terceiros).
- **`edge`**: fingerprint de WAF/CDN (preflight + sonda), **backoff
  adaptativo** global em 429/503/Retry-After (só desacelera; teto do
  escopo intacto) e **cache poisoning** com prova segura (cache-buster
  único do operador + confirmação em requisição limpa).
- IA embutida ganhou explicação/correção dos achados novos; demo ganhou
  página/JS/source map, WAF simulado, cache envenenável e alvos de
  template. 146 testes.
- Fora de propósito: request smuggling/desync ativo e HTTP/2 —
  detecção arrisca terceiros e exige stack própria; documentado como
  limite honesto.

## 2.3.0 — 2026-12-09

### Novo módulo `advanced`
- **JWT**: quebra offline de segredo HMAC fraco (wordlist embutida, sem
  rede, segredo nunca impresso), claims fracas (sem aud/iss), privilégio
  no payload.
- **GraphQL**: introspection, batching e sugestões de campo.
- **XXE**: expansão de entidade interna de prova (nunca entidade externa
  para destino arbitrário).
- **Prototype pollution**: marcador em `__proto__` com releitura —
  achado só se persistir fora do eco.
- **Desserialização**: detecção passiva de blobs Java/PHP/pickle/.NET.
- **OAuth/OIDC**: discovery (PKCE, implicit, password grant) e sonda de
  `redirect_uri` aberto.
- **Host-header injection** e **NoSQL injection** ($ne/$gt com replay).
- Demo local ganhou endpoints plantados para cada check; IA embutida
  ganhou explicação/correção para todos eles.

### CVE
- Base local: **226 → 299 CVEs** curadas (Grafana, GitLab, Jenkins,
  WordPress, Drupal, Joomla, Jetty, Werkzeug, Gunicorn, HAProxy, Squid,
  RabbitMQ, MongoDB, WebLogic, WildFly, Varnish, Dovecot e mais).
- `affected` aceita **lista de faixas** (uma por branch corrigida em
  versão diferente) — menos falso positivo em PHP/OpenSSL/GitLab etc.
- **CISA KEV**: `authz-matrix update-cve-db` baixa o catálogo de
  exploração ativa e grava base enriquecida; `--kev-file` aplica offline.
  Achado KEV ganha alerta de priorização (e ransomware) no relatório.
- Fingerprints novos: Grafana, Kibana, HAProxy, Squid, RabbitMQ,
  MongoDB, Drupal, Joomla, Solr, ActiveMQ, WebLogic, WildFly, Varnish,
  OpenLDAP, Dovecot, Memcached + headers `X-Jenkins`/`X-Grafana-Version`
  etc.

### Performance
- Fuzzing **paralelo** (`--workers`, padrão 5, teto 20) com rate-limit
  por espaçamento thread-safe: acelera a espera de rede sem furar o
  teto de req/s do escopo. O disparo do race do hunter continua
  simultâneo de verdade.
- **Cache** de respostas GET idênticas dentro da execução
  (`--no-cache` desliga); não conta no orçamento anti-abuso.
- Wordlist de conteúdo: 163 → 207 caminhos.

### Integração e empacotamento
- **SARIF 2.1.0** (`--sarif`, gerado pelo `scan`): GitHub Code Scanning
  com fingerprint estável por achado.
- **Dockerfile** (usuário não-root) e `.dockerignore`.
- **CI** (`.github/workflows/ci.yml`, Python 3.9/3.11/3.12) e exemplo de
  Action de scan com upload SARIF (`examples/github-action-scan.yml`).
- **Completions** bash/zsh/fish geradas do parser
  (`authz-matrix completion bash`).
- **README.en.md** (resumo em inglês).

## 2.2.0 — 2026-12-09

IA embutida (offline + LLM opcional), UX premium (scan/wizard/dashboard/
HTML), caçador de falhas novas e salvaguardas fortes (escopo declarado
com checksum, tetos duros, log de auditoria). 120 testes.

## 2.0.0 — 2026-12-09

Suíte de pentest completo: recon estilo nmap, injeção
(XSS/SQLi/SSTI/traversal/redirect/SSRF/CMDi/CRLF), fuzzing, base local
de CVEs, relatórios MD/HTML/JSON, baseline/diff para CI. 93 testes.

## 1.0.0 — 2026-12-09

Matriz de autorização multi-identidade (BOLA/BFLA/BOPLA) com superfície
web/nuvem/API. 74 testes.
