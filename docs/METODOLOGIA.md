# Metodologia — o método authz-matrix

Identidade própria, construída sobre o que as referências consagradas
ensinam (OWASP WSTG/ASVS, PTES, PortSwigger Web Security Academy,
práticas de Burp/ZAP/Nuclei/katana) — técnicas e ideias
reimplementadas do zero, sem código de terceiros, em português e com
salvaguardas visíveis.

## As sete fases

1. **Mapear** — superfície antes de ataque: origem atrás da CDN,
   crawler + endpoints em JS, portas/banner, WAF/cache. Quem não
   inventaria, não testa. *(origin, crawl, recon, edge, evasion)*
2. **Autenticar** — como a identidade nasce e vive: enumeração,
   fixation, entropia/rotação de sessão, cookie, MFA, JWT/OAuth.
   *(authn, advanced)*
3. **Autorizar** — onde mora o impacto em API: matriz
   multi-identidade BOLA/BFLA/BOPLA com detector de enforcement.
   *(authz)*
4. **Injetar** — entrada virando código/consulta/comando: XSS
   (refletido, armazenado, DOM), SQLi, SSTI, XXE, SSRF em allowlist,
   GraphQL, NoSQL, prototype pollution. *(injection, xss, advanced,
   templates)*
5. **Tempo-real e agentes** — os canais que o scanner HTTP esquece:
   WebSocket sem auth/CSWSH e servidor MCP (ferramentas que um agente
   de IA pode chamar) sem auth, com Origin estrangeiro ou descrição
   envenenada — auditado só com initialize/list, nunca tools/call.
   *(websocket, mcp)*
6. **Caçar o novo** — falha conhecida é commodity; comportamento
   inesperado é onde mora o zero-day: fuzzing inteligente com
   corpus, diferencial entre papéis, hipóteses de lógica de negócio,
   triagem por replay. *(hunter, fuzz, cve, surface)*
7. **Encadear e provar a correção** — atacante pensa em cadeia,
   scanner pensa em linha: a IA liga achados reais em trilhas de
   comprometimento, aponta o elo mais barato de quebrar e o
   baseline no CI prova que a correção segurou. *(ai, baseline)*

## Princípios (o que não negociamos)

- **Autorização primeiro**: `--authorized` + escopo declarado com
  recusa fora de escopo. Sem isso, a ferramenta não roda.
- **Payload de prova, nunca de destruição**: marcador inerte, sleep
  curto, leitura. Sem brute force, DoS, persistência, shell reverso
  ou exploração destrutiva.
- **Efeito colateral só declarado**: gravar, reutilizar, correr race
  ou tentar login exige alvo/conta de teste explícitos na config.
- **Evidência redigida**: segredo, token e dado pessoal nunca entram
  no relatório; credencial só em variável de ambiente.
- **Honestidade de cobertura**: o que não testamos (smuggling ativo,
  HTTP/2, DOM com execução real) está declarado como limite, não
  escondido atrás de marketing.
- **Sem backdoor**: proteção é escopo + teto + auditoria, visível e
  igual para todos. Senha embutida em código aberto não protege nada.

## Referências de método

OWASP Web Security Testing Guide (WSTG) e API Security Top 10 ·
PTES (Penetration Testing Execution Standard) · PortSwigger Web
Security Academy (DOM XSS, WebSockets/CSWSH, cache poisoning) ·
OWASP MCP Top 10 e especificação MCP (Streamable HTTP) ·
práticas públicas de Burp Suite, OWASP ZAP, Nuclei/katana
(ProjectDiscovery) e wafw00f/Dalfox (fingerprint de WAF).
