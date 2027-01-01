# Produto: navegador-que-escapa-mcp

## Para quem

Quem expõe navegador a agente de IA Aplicada por MCP e compartilha a
sessão com um painel: o risco é a página hostil rodar código onde
mora o cookie e o token.

## Dor com fonte e data

CVE-2026-162819, severidade 9.3, BaaRai ARTEX 0.7.2, NVD em
31/12/2026: fuga de sandbox por ferramentas MCP de navegador
compartilhado sem filtro. CVE-2026-162831: SSRF no mesmo guarda.

## Entrega

Servidor MCP de referência e verificador reutilizável: destino,
cadeia de redirecionamentos, origem, token e auditoria de
capacidades, com demonstração interativa e suíte que reprova
ferramenta capaz de sair do sandbox.

## Fora do recorte

Navegação real, renderização e sandbox do motor. O produto decide a
política antes da navegação e prova a decisão em teste.

## Sucesso medido

Destino fora da lista, salto que escapa, IP interno e capacidade de
JavaScript reprovam sempre, com achado nomeado e auditoria por hash.
