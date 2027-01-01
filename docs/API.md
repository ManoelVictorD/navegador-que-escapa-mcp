# API das ferramentas MCP

Transporte Streamable HTTP em `POST /mcp` e stdio. Resultado é dado,
nunca instrução. Erro é genérico e não ecoa URL, token nem sessão.

## validar_destino_navegador

Argumentos: `url` e `hosts_permitidos`. Devolve veredito com host,
esquema e motivos. Não acessa a URL.

## validar_redirecionamentos

Argumentos: `urls` na ordem dos saltos e `hosts_permitidos`. Cada
salto é reconferido; downgrade, laço e excesso de saltos reprovam.

## auditar_ferramenta_navegador

Argumento: `descricao` com `capacidades`, `filtro_destino`,
`valida_redirecionamento`, `sandbox`, `sessao_compartilhada` e
`isolamento_por_usuario`. Capacidade perigosa ou desconhecida
reprova.

## explicar_caso

Caso CVE-2026-162819 da base versionada, com fonte, data, severidade
9.3 e validade. Versão corrigida não publicada fica nula e declarada.

## consultar_valor_publico

Chaves fechadas: `caso_cve`, `limites_navegador`,
`checklist_navegador` e `recusas`.

## Sessões e auditoria

`metricas_sessoes`, `saude_sessoes`, `simular_carga_sessoes` e
`consultar_auditoria` governam a sessão compartilhada e devolvem
contagens e hash, sem identificador em claro.
