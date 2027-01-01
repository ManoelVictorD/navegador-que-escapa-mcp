# ADR 0001: portaria antes da navegação

Contexto: confiar no padrão da ferramenta de navegador é a falha do
caso CVE-2026-162819. Sem filtro de destino, validação após
redirecionamento e auditoria de capacidades, o conteúdo da página
escapa do sandbox e roda no processo do painel, e o guarda vira vetor
de SSRF, como na CVE-2026-162831.

Decisão: política fechada e falha fechada. Host exato da lista, cada
salto reconferido, IP não público recusado, origem e token
conferidos, capacidade perigosa ou desconhecida reprovando a
ferramenta antes do uso. Nenhuma URL é acessada pelo verificador.

Consequência: ferramenta legítima precisa declarar capacidades e
garantias, e destino novo entra na lista por decisão explícita, nunca
por conveniência do agente.
