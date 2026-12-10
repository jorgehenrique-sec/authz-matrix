# Guia rápido — authz-matrix em 5 minutos

> Só em alvo seu ou com autorização expressa. `--authorized` é a sua
> confirmação disso; o arquivo de escopo trava o resto.

## 1. Instalar

```bash
git clone https://github.com/jorgehenrique-sec/authz-matrix
cd authz-matrix
pip install .            # ou: python3 -m authz_matrix --help
```

## 2. Primeiro scan (um comando)

```bash
authz-matrix scan https://seu-alvo.exemplo/busca?q=teste --authorized
# dashboard no terminal + relatorio.md + relatorio.html + relatorio.sarif
authz-matrix scan https://seu-alvo.exemplo --authorized --fast   # surface+cve
authz-matrix wizard      # guiado, zero arquivo
```

## 3. Escopo declarado (recomendado em cliente)

```bash
authz-matrix --init-scope escopo.json   # edite alvos/validade/tetos
authz-matrix --sign-scope escopo.json   # checksum de integridade
authz-matrix scan https://cliente.exemplo --authorized --scope escopo.json
```

Alvo fora do escopo, vencido ou adulterado é **recusado antes de
qualquer requisição** — e a recusa vai para o log de auditoria.

## 4. Configuração completa (matriz + módulos)

```bash
export OWNER_TOKEN="Bearer ..." OTHER_TOKEN="Bearer ..." ADMIN_TOKEN="Bearer ..."
export AUTHN_USER="usuario-teste" AUTHN_PASS="senha-da-conta-de-teste"
authz-matrix --config examples/config-suite.exemplo.json --authorized \
  --modules all -o relatorio.md --html relatorio.html --json relatorio.json
```

Credencial só em variável de ambiente — a config guarda o nome dela.
Seções que pedem declaração explícita (efeito colateral ou conta de
teste): `xss.stored` (grava marcador inerte), `authn.login/reset`
(2 tentativas de enumeração + prova de fixation), `hunter.logic`
(reuso/race só com `--aggressive` + escopo).

## 5. CI: travar regressão

```bash
authz-matrix --config config.json --authorized --baseline-out baseline.json
# nas próximas execuções:
authz-matrix --config config.json --authorized \
  --baseline baseline.json --only-regressions   # exit 1 só se piorar
```

Exit codes: `0` limpo · `1` achado/regressão · `2` erro de uso ou
falta do `--authorized`.

## 6. Demo local (laboratório vulnerável)

```bash
python3 examples/demo_api.py &          # 127.0.0.1:8765
export OWNER_TOKEN="Bearer token-dono" OTHER_TOKEN="Bearer token-outra" \
       ADMIN_TOKEN="Bearer token-admin" AUTHN_USER="dono" AUTHN_PASS="demo123"
authz-matrix --config examples/config-suite.exemplo.json --authorized --modules all
```

## Ler o relatório

1. **Nota A–F** e resumo executivo da IA (offline; `--ai` usa a sua
   chave de LLM, só com metadados redigidos).
2. **⛓️ Cadeias de ataque**: achados ligados em trilha de
   comprometimento, com o elo mais barato para quebrar cada uma.
3. **Ordem de correção** por impacto real, com explicação e código.
4. Achados por módulo, matriz completa e evidências redigidas.

Mapa do código: [ARQUITETURA.md](ARQUITETURA.md) ·
Método: [METODOLOGIA.md](METODOLOGIA.md)
