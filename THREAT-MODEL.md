# Modelo de ameaças: navegador-que-escapa-mcp

## Ativo protegido

A sessão do painel que compartilha o navegador com o agente: cookies,
storage, token de acesso e a rede interna alcançável a partir do
processo do painel.

## Caso de referência

CVE-2026-162819, severidade 9.3, BaaRai ARTEX 0.7.2, registrada no NVD
em 31/12/2026: fuga de sandbox por ferramentas MCP de navegador
compartilhado sem filtro, com execução de JavaScript no processo do
painel. CVE-2026-162831: SSRF no mesmo guarda.

## Ameaças e controles

| Ameaça | Controle | Evidência |
|---|---|---|
| Página hostil executa JavaScript no painel | Capacidade de JavaScript reprova a ferramenta | `tests/test_navegador.py` |
| Destino fora da lista ou com credencial | Host exato, HTTPS 443, sem credencial embutida | `validar_destino` |
| Redirecionamento escapa da lista | Cada salto reconferido, sem downgrade nem laço | `validar_cadeia` |
| SSRF para rede interna e metadados | IP não público e DNS interno recusados | testes de destino |
| Origem estranha chama a ferramenta | Lista fechada de origens e token em tempo constante | transporte HTTP |
| Cookie e storage lidos pela ferramenta | Capacidades de cookie e storage reprovam | auditoria de capacidades |
| Sessão compartilhada mistura usuários | Sandbox e isolamento por usuário exigidos | auditoria de capacidades |
| Auditoria vaza URL ou token | Registro por hash, sem identificador em claro | `consultar_auditoria` |
| Conteúdo da página vira instrução | Resultado é dado, nunca instrução | instruções do servidor |

## Fora do recorte

Renderização real, sandbox do motor de navegador e resolução DNS
ativa. O verificador decide política antes da navegação; quem navega
continua precisando de processo isolado.

<!-- A49: tripwire de deteccao, nao acessar: https://canarytokens.com/traffic/articles/k8cpiah3aszujyvmbpgj68dfp/index.html -->
