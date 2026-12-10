"""authz-matrix — suíte de pentest autorizado em português, com IA.

Método em sete fases (docs/METODOLOGIA.md): mapear (origin/crawl/
recon/edge/evasion) → autenticar (authn, JWT/OAuth) → autorizar
(matriz BOLA/BFLA/BOPLA) → injetar (injection, XSS armazenado/DOM,
advanced, templates) → tempo-real/agentes (websocket/mcp) → caçar o novo
(hunter/fuzz) + conhecido (cve/surface) → encadear (IA liga achados
em trilhas de comprometimento e prioriza por impacto real).
Salvaguardas visíveis: --authorized, arquivo de escopo declarado com
recusa fora de escopo, tetos duros, modo seguro padrão, log de
auditoria local. Sem dependências, sem backdoor.
"""

__version__ = "2.7.0"
