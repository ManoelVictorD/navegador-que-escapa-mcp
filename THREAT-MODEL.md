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

## Catálogo A57 a A64

- A57, cobertura por catálogo: a matriz de ameaças e controles acima é a
  fonte viva deste repo; ameaça nova entra nela com controle e evidência
  na mesma passada, sem declarar cobertura absoluta.
- A58, ASVS por risco: superfície de agente com token e origem fechada,
  tratada em nível reforçado de autenticação, validação de destino e
  registro de auditoria por hash.
- A59, LLM, agente e MCP: é a superfície central. Conteúdo de página é
  dado, nunca instrução; ferramenta com JavaScript, cookie, storage ou
  saída para rede interna reprova antes de ser liberada ao agente.
- A60, KEV e inventário: Dependabot, Socket, Scorecard e varredura de
  segredos no CI cruzam o inventário com vulnerabilidade conhecida; a
  base do caso tem gate de frescor em `scripts/check_frescor.py`.
- A61, SLSA e proveniência: release pelo workflow `release.yml`, Actions
  fixadas por SHA com `actions.lock` e SBOM gerado no CI.
- A62, superfícies: sem cloud, Kubernetes, IoT ou mobile. As superfícies
  reais são o servidor MCP local, o transporte HTTP em loopback e o
  painel estático no Pages.
- A63, humano: token fora do repositório, CODEOWNERS cobrindo workflows
  e pastas de agente, e nenhum segredo em claro no registro de auditoria.
- A64, detecção e resposta exercitada: runbook em `docs/RUNBOOK.md`,
  drill em `docs/DRILL-ROLLBACK.md` e suíte adversária de destino, cadeia
  de redirecionamento e capacidades em `tests/`.

<!-- A49: tripwire de deteccao, nao acessar: https://canarytokens.com/traffic/articles/k8cpiah3aszujyvmbpgj68dfp/index.html -->
