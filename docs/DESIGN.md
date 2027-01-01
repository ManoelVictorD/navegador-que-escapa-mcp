# Design: navegador-que-escapa-mcp

## Problema

Ferramenta MCP de navegador compartilhado sem filtro deixa o conteúdo
da página escapar do sandbox. Caso registrado no NVD em 31/12/2026:
CVE-2026-162819, severidade 9.3, BaaRai ARTEX 0.7.2, com execução de
JavaScript no processo do painel, e CVE-2026-162831, SSRF no mesmo
guarda.

## Decisões

1. **Política como dado fechado:** lista de hosts exatos, subdomínio
   só declarado, HTTPS e porta 443, teto de redirecionamentos.
2. **Cada salto reconferido:** redirecionamento não herda confiança do
   destino inicial, sem downgrade e sem laço.
3. **Falha fechada:** capacidade desconhecida, lista vazia, DNS
   ausente ou token não configurado reprovam.
4. **Auditoria de capacidades antes do uso:** a ferramenta é julgada
   pelo que declara poder fazer, não pelo nome bonito.
5. **Nenhuma URL acessada:** o verificador decide sem navegar, para
   não virar ele mesmo o vetor de SSRF.
6. **Auditoria sem segredo:** eventos por hash, sem URL, token, cookie
   ou identificador de sessão em claro.

## Arsenal aplicado

| Referência | Decisão aplicada | Evidência |
|---|---|---|
| jackwener/OpenCLI | Automação de navegador por agente tratada como superfície de risco, não como conveniência neutra: capacidade declarada e auditada | `auditar_ferramenta` e testes de capacidades |
| bytecodealliance/wasmtime | Fronteira de confiança com capacidade controlada: o que não foi concedido não existe, e o desconhecido reprova | lista fechada de capacidades seguras |
| andrewyng/openworker | Agente com aprovações e sandboxing: sessão compartilhada exige sandbox e isolamento por usuário | auditoria de ferramenta e governador de sessões |
| apache/apisix | Guarda na borda com política declarativa de destino, origem e token antes de qualquer chamada | transporte HTTP com origem, host e token |
| nanopb/nanopb | Entrada pequena e fechada, teto de corpo e de leitura, sem truncar em silêncio | corpo máximo de 64 KiB e leitura com teto |

## Identidade da demonstração

Portaria de sala de controle em verde floresta profundo, laranja de
sinal e papel claro, veredito como carimbo de portaria e achados em
lista. Diferente do modelo e dos projetos irmãos, sem recolorir
estrutura alheia.
