# Arquitetura — authz-matrix

Mapa para entender (e evoluir) a suíte sem se perder. Um arquivo por
responsabilidade, zero dependências, Python 3.9+.

## Fluxo de uma execução

```
CLI (cli.py)
  │  --authorized + escopo declarado + orçamento global + rate-limit
  ▼
Módulos (cada um devolve Finding[]; authz devolve células da matriz)
  │  origin → edge → evasion → crawl → authz → authn → xss →
  │  websocket → mcp → surface → recon → injection → advanced → fuzz →
  │  hunter → templates → cve
  ▼
IA embutida (ai.py)
  │  explica (base local) → prioriza por impacto → encadeia achados
  │  em trilhas de comprometimento → resumo executivo
  ▼
Relatórios (report.py / sarif.py / ux.py)
     Markdown · HTML premium · JSON · SARIF · dashboard no terminal
     + baseline/diff para CI + log de auditoria local
```

## Módulos por fase do pentest

| Fase | Módulos | Arquivos |
|---|---|---|
| Mapear | `origin`, `crawl`, `recon`, `edge`, `evasion` | `origin.py`, `discovery.py`, `recon.py`, `edge.py`, `evasion.py` |
| Autenticar | `authn`, `advanced` (JWT/OAuth) | `authn.py`, `advanced.py` |
| Autorizar | `authz` (BOLA/BFLA/BOPLA) | `checks.py`, `core.py` |
| Injetar | `injection`, `xss`, `advanced`, `templates` | `injection.py`, `xss.py`, `templates.py` |
| Tempo-real/agentes | `websocket`, `mcp` | `websocket.py`, `mcp.py` |
| Caçar o novo | `hunter`, `fuzz` | `hunter.py`, `fuzz.py` |
| Conhecido | `cve`, `surface` | `cve.py`, `surface.py`, `data/` |
| Encadear | IA (cadeias de ataque) | `ai.py` |

## Contratos internos

- **`Finding`** (`findings.py`) é o modelo único de achado: módulo,
  check, severidade, título, alvo, detalhe, evidência **redigida**,
  correção, confiança. Relatório, nota, baseline e SARIF consomem só
  isso — módulo novo não precisa tocar em relatório.
- **`fetch`** é injetado pela CLI em todos os módulos HTTP: orçamento
  global anti-abuso, rate-limit por espaçamento, backoff adaptativo e
  cache vivem num lugar só. Módulo não abre conexão HTTP por conta
  própria (exceções declaradas: `recon`/`origin`/`websocket`, com
  tetos próprios e contagem no orçamento quando aplicável).
- **Credencial nunca no arquivo**: config guarda o *nome* da variável
  de ambiente; valor não entra em relatório nem em log.
- **Payload de prova**: marcador inerte, sleep curto, leitura — nunca
  destruição, persistência, brute force ou DoS. Efeito colateral
  (gravar comentário, reuso, race) só em alvo declarado na config e,
  quando aplicável, atrás de `--aggressive` + escopo.
- **Sem backdoor**: salvaguardas visíveis e iguais para todos
  (`scope.py`): `--authorized`, escopo declarado com checksum e
  recusa fora de escopo, tetos duros, modo seguro padrão, auditoria.

## Como adicionar um módulo novo

1. Crie `authz_matrix/<modulo>.py` devolvendo `List[Finding]`, com
   fetch injetado e tetos próprios documentados no topo do arquivo.
2. Registre em `ALL_MODULES` e na ordem de execução da CLI; seção de
   config própria em `suite["<modulo>"]`.
3. Adicione explicação na base da IA (`KNOWLEDGE` em `ai.py`) e, se
   fizer sentido, regra de cadeia em `_CHAIN_RULES`.
4. Plante o alvo na demo (`examples/demo_api.py`) nos dois sabores:
   vulnerável **e** seguro (controle anti falso positivo).
5. Testes unitários + integração; README, CHANGELOG e este mapa.

## Dados embutidos

`authz_matrix/data/`: base de CVEs (`cves.json`), templates
declarativos (`templates.json`) e wordlist de descoberta
(`wordlist.txt`). Atualizáveis sem tocar em código
(`update-cve-db`, `--templates`, `--wordlist`).
