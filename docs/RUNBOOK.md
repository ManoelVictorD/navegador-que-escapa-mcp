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

## Rollback
Rollback é reverter o commit pelo GitHub e republicar o Pages pelo
workflow `pages.yml`, conferindo CI e painel no HEAD restaurado. Se a
reversão for de regra de destino ou de capacidade, rodar antes
`python -m pytest tests/test_navegador.py tests/test_adversarial.py`
para provar que a versão anterior continua reprovando JavaScript,
cookie, storage e destino interno. O drill registrado está em
`docs/DRILL-ROLLBACK.md` e o roteiro completo em `docs/ROLLBACK.md`.
Nunca liberar ferramenta reprovada como atalho de rollback.

## Escalação e contatos
Responsável pela operação é o mantenedor do repositório, acionado por
issue de alerta para falso positivo de destino e por relato privado
para suspeita de fuga real de sandbox, conforme `SECURITY.md`. Quem
chamar primeiro é o mantenedor; a equipe dona do painel que expõe o
navegador entra em seguida para manter a ferramenta desligada até a
correção. Papéis, prazo de primeira resposta e canal privado estão em
`INCIDENT-RESPONSE.md`.
