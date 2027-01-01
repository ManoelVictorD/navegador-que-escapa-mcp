# navegador-que-escapa-mcp

Verificador de ferramenta MCP de navegador compartilhado: antes de o
agente navegar, destino, redirecionamento e capacidades passam pela
portaria. Se a ferramenta pode executar JavaScript, ler cookie ou
sair para a rede interna, ela reprova antes de nascer.

**Demonstração:** https://manoelvictord.github.io/navegador-que-escapa-mcp/

## A dor, com fonte e data

Em 31/12/2026 o NVD registrou a CVE-2026-162819, severidade 9.3, no
BaaRai ARTEX 0.7.2: ferramentas MCP de navegador compartilhado sem
filtro permitem escapar do sandbox e executar JavaScript no processo
do painel. A CVE-2026-162831 trata de SSRF no mesmo guarda. Quem
expõe navegador ao agente sem portaria entrega a sessão do painel ao
conteúdo da página. A versão corrigida não foi publicada na fonte
consultada, e este projeto não inventa: fica declarado como não
publicado na base versionada.

## O que ele faz

- **Destino fechado:** host exato da lista de permitidos, subdomínio
  só quando declarado, só HTTPS na porta 443, sem credencial
  embutida e sem caminho de travessia.
- **Redirecionamento conferido:** cada salto passa pela mesma
  portaria, sem downgrade de HTTPS, sem laço e com teto de 5 saltos.
- **SSRF recusado:** IP privado, loopback, link-local, host interno e
  resolução DNS para endereço não público reprovam.
- **Origem e token:** origem em lista fechada e token conferido em
  tempo constante, falha fechada sem token configurado.
- **Auditoria de capacidades:** executar JavaScript, evaluate, script,
  cookies, storage, download, upload, arquivo local, interceptação de
  rede, credenciais e DevTools reprovam a ferramenta. Capacidade
  desconhecida também reprova.
- **Sessão compartilhada governada:** sandbox e isolamento por usuário
  exigidos na auditoria, teto de sessões, expiração por ociosidade e
  auditoria por hash, sem URL, token ou cookie em claro.

Resultado é dado, nunca instrução: conteúdo de página não vira
comando, e nenhuma URL é acessada pelo verificador.

## Ferramentas MCP

| Ferramenta | O que devolve |
|---|---|
| `validar_destino_navegador` | Veredito de um destino contra a lista de hosts |
| `validar_redirecionamentos` | Veredito da cadeia inteira, salto a salto |
| `auditar_ferramenta_navegador` | Aprovação ou achados pelas capacidades declaradas |
| `explicar_caso` | Caso CVE-2026-162819 da base versionada, com fonte e validade |
| `consultar_valor_publico` | Checklist, limites e recusas por chave fechada |
| `metricas_sessoes` | Sessões ativas, teto, ocupação, expirações e recusas |
| `saude_sessoes` | Garantias do verificador e métricas atuais |
| `simular_carga_sessoes` | Simulação determinística do teto sob carga |
| `consultar_auditoria` | Eventos por hash, sem identificador em claro |

## Como rodar

```bash
pip install .
NAVEGADOR_QUE_ESCAPA_TOKEN=<seu-token> navegador-que-escapa-mcp --porta 8765
curl -s http://127.0.0.1:8765/metricas
```

Transporte Streamable HTTP em `POST /mcp` ou stdio com
`--transporte stdio`. Fora de loopback o token é obrigatório e o
servidor recusa subir sem ele. Origens e hosts aceitos vão em
`NAVEGADOR_QUE_ESCAPA_ORIGENS` e `NAVEGADOR_QUE_ESCAPA_HOSTS`,
separados por vírgula.

## Recorte declarado

O verificador confere política e capacidades declaradas; ele não
navega, não resolve DNS por conta própria e não substitui o sandbox
do navegador. Resolução DNS conferida entra como entrada opcional do
núcleo, para quem já resolve no próprio guarda. Fora do recorte:
renderização, clique real e leitura de página.

## Dados e frescor

A base do caso vive em `data/caso.json`, versão 2026.12.31, válida
até 31/01/2027, com mecanismo de frescor que falha no CI quando a
validade vence. Campo sem fonte fica nulo e declarado.

## Testes

```bash
pip install -e ".[dev]"
python -m pytest
```

A suíte cobre destino, cadeia, origem, token, capacidades, transporte
HTTP, E2E por stdio, adversário de IA Aplicada, estados da interface
e regressão visual. Detalhes em `docs/TESTES.md` e
`docs/MATRIZ-TESTES.md`.

## Segurança

Reporte de vulnerabilidade pelo canal privado do GitHub, conforme
`SECURITY.md`. Modelo de ameaças em `THREAT-MODEL.md`.

<!-- A49: tripwire de deteccao, nao acessar: https://canarytokens.com/traffic/articles/k8cpiah3aszujyvmbpgj68dfp/index.html -->

Licença MIT. Feito por Manoel Victor Duarte, Cybersecurity e IA
Aplicada, Belo Horizonte, Minas Gerais.
