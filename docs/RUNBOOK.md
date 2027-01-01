# Runbook: navegador-que-escapa-mcp

## Subir

```bash
NAVEGADOR_QUE_ESCAPA_TOKEN=<seu-token> navegador-que-escapa-mcp --porta 8765
curl -s http://127.0.0.1:8765/healthz
curl -s http://127.0.0.1:8765/metricas
```

Fora de loopback sem token o servidor recusa subir. Origens e hosts
aceitos: `NAVEGADOR_QUE_ESCAPA_ORIGENS` e
`NAVEGADOR_QUE_ESCAPA_HOSTS`.

## Sinais de fuga tentada

- Auditoria com veredito reprovado em destino ou cadeia.
- Achado de capacidade de JavaScript, cookie ou storage.
- Origem fora da lista fechada no transporte HTTP.

Resposta: manter a ferramenta reprovada, revisar a lista de hosts e
só liberar com filtro, sandbox e isolamento declarados e testados.

## Frescor da base

`scripts/check_frescor.py` falha quando a validade da base do caso
vence. Revisar a fonte no NVD, atualizar `data/caso.json` e
sincronizar as cópias com `scripts/sync_demo_data.py`.
