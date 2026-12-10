"""authz-matrix — suíte de pentest autorizado em português, com IA.

Matriz de autorização de API (BOLA/BFLA/BOPLA) + recon de portas estilo
nmap + injeção (XSS/SQLi/SSTI/traversal/redirect/SSRF/CMDi/CRLF) +
fuzzing + caçador de falhas novas (fuzzing inteligente, diferencial,
lógica de negócio) + base local de CVEs + superfície web/nuvem/API +
camada de IA embutida (offline; LLM opcional com a chave do usuário).
Salvaguardas visíveis: --authorized, arquivo de escopo declarado com
recusa fora de escopo, tetos duros, modo seguro padrão, log de
auditoria local. Sem dependências, sem backdoor.
"""

__version__ = "2.2.0"
