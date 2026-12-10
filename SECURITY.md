# Uso responsável e segurança

O **authz-matrix** é uma suíte de pentest autorizado: matriz de
autorização (BOLA/BFLA/BOPLA), recon de portas, injeção
(XSS/SQLi/SSTI/traversal/redirect/SSRF/command injection/CRLF), fuzzing,
caçador de falhas novas (fuzzing inteligente, análise diferencial,
hipóteses de lógica de negócio), matching de CVEs conhecidas, superfície
web/nuvem/API e camada de IA embutida (offline; LLM opcional com a chave
do próprio usuário).

## Modelo de salvaguardas

Ferramenta poderosa não se protege com segredo embutido: senha/backdoor
em código aberto é extraível e destruiria a confiança de quem usa e de
quem avalia o projeto. A proteção aqui é **visível e verificável**:

1. **`--authorized` obrigatório** em toda execução de teste, com
   confirmação interativa do host alvo no terminal (pulável com
   `--yes` em CI).
2. **Arquivo de escopo declarado** (`--scope escopo.json`, modelo via
   `--init-scope`): operador, referência da autorização, alvos
   permitidos (host, `*.dominio`, `host:porta`), validade, módulos
   permitidos, tetos de taxa/volume e se o modo agressivo é permitido.
   Alvo fora do escopo, autorização vencida ou módulo não permitido são
   **recusados antes de qualquer requisição**. O arquivo carrega
   checksum SHA-256 de integridade (`--sign-scope`): alteração depois
   de declarado é detectada.
3. **Tetos duros no código**, que nenhum arquivo consegue elevar: taxa
   máxima de requisições, volume máximo por execução, um host por vez
   (sem varredura de faixa/CIDR), teto de portas/casos e metadados de
   nuvem (169.254.169.254 etc.) nunca como alvo direto fora de escopo
   explícito.
4. **Modo seguro por padrão**: payloads de prova (marcador, condição
   booleana, `sleep` curto com replay, leitura de arquivo-assinatura),
   somente leitura. Checks com efeito colateral do caçador (reuso de
   cupom/token, race condition) só rodam com `--aggressive`, escopo que
   permita e alvo **declarado** na configuração — nunca contra rota
   adivinhada, com paralelismo limitado.
5. **Log de auditoria local** em JSONL (`~/.authz-matrix/audit.log`,
   configurável com `--audit-log`): cada execução e cada recusa gravam
   quem, quando, alvo, módulos, escopo e resultado. Sem credenciais,
   sem evidência.
6. **Sem destruição**: nada de brute force de credenciais, DoS,
   exploração destrutiva, persistência, backdoor ou shell reverso. CVE
   é verificação segura (versão/banner) — o exploit nunca é disparado.
   SSRF só contra allowlist do operador.
7. **Dados do operador protegidos**: credenciais de teste só em
   variáveis de ambiente (a ferramenta recusa valor em arquivo),
   evidências redigidas e IA offline por padrão — com `--ai`, só
   metadados redigidos vão para o LLM do próprio usuário, nunca
   evidência.

A versão pública é a mesma para todos, sem acesso oculto ou modo
secreto. As proteções acima fazem parte do desenho da ferramenta e são
o que a torna apresentável em portfólio e utilizável por equipes de
segurança. A decisão de publicar ou manter privado é do autor; em
qualquer caso, o modelo de uso responsável é este.

## Aviso legal

Uso sem autorização pode violar a legislação aplicável (no Brasil, por
exemplo, a Lei nº 12.737/2012 e o Marco Civil da Internet) e é
responsabilidade exclusiva de quem executa. Rode apenas em sistemas
**próprios** ou com **autorização expressa** do proprietário, dentro do
escopo combinado.

## Relatar vulnerabilidade na ferramenta

Encontrou um problema de segurança no próprio authz-matrix? Abra uma
issue no repositório ou contate o autor pelo LinkedIn
(https://www.linkedin.com/in/jorge-henrique-moreira-e-silva) sem incluir
credenciais ou dados de terceiros.
