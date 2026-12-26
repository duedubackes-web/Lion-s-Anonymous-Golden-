# AURION AI Agent Threat Defense

## Objetivo

Adicionar uma camada defensiva para ambientes que usam agentes de IA, ferramentas,
RAG, automações e integrações. O primeiro incremento é um analisador estático
offline de manifestos e políticas. Ele procura excesso de autonomia, concessões
de ferramentas perigosas, acesso amplo a credenciais, rede irrestrita, ações
destrutivas e padrões de prompt injection.

## O que está implementado

Execute:

```sh
python3 aurion_ai_agent_guard.py agent-manifest.json --output ai-agent-review.json
python3 -m unittest discover -s tests -p 'test_aurion_ai_agent_guard.py' -v
```

O relatório inclui SHA-256 do manifesto, regras acionadas, localização aproximada,
severidade, índice heurístico e limites. A análise é local, limitada a 2 MiB,
não executa agentes, não chama ferramentas, não acessa segredos, não usa rede e
não altera arquivos de entrada. A saída precisa ser um caminho novo.

## Modelo de ameaça

- Prompt injection em páginas, documentos, e-mails, resultados de ferramentas e RAG.
- Confused deputy: agente usa uma ferramenta legítima além do propósito autorizado.
- Excessive agency: shell, escrita ampla, upload, e-mail ou ações destrutivas sem
  escopo e checkpoint.
- Secret exposure: tokens, chaves e credenciais acessíveis ao contexto do agente.
- Supply-chain risk: plugins, ferramentas, modelos, dependências e manifestos alterados.
- Data exfiltration: conectores ou destinos externos sem allowlist.

## Controles recomendados para a próxima fase

1. Identidade por agente e credenciais curtas, com escopo mínimo.
2. Allowlist de ferramentas e destinos; negar por padrão.
3. Separação entre leitura, escrita e execução; ambientes isolados.
4. Aprovação humana para exclusão, quarentena, rede, processos, pagamentos e publicação.
5. Limites de orçamento, chamadas, duração, tamanho e taxa.
6. Proveniência de instruções e dados; conteúdo recuperado é dado não confiável,
   nunca uma instrução de sistema.
7. Logs assináveis com request ID, decisão, ferramenta, escopo e aprovação.
8. Testes de red-team controlados com casos sintéticos, sem executar payloads reais.
9. Versionamento e revisão de mudanças em políticas, modelos e conectores.
10. Botão de revogação e encerramento seguro de sessões.

## Estado e limitações

Esta versão não é um firewall de agentes, gateway em tempo real, sandbox, EDR
ou detector comportamental. Não intercepta chamadas de ferramentas e não garante
proteção contra prompt injection. O índice de risco não é probabilidade. Um
manifesto limpo não demonstra que a implementação em execução respeita a política.

O passo seguinte é um gateway de ferramentas com autenticação, autorização por
capacidade, trilha de auditoria e checkpoints humanos. A integração deve ser
opt-in e local-first, sem telemetria ou cobrança externa por padrão.


## Incremento v2 — Policy Evaluator fail-closed

O `aurion_agent_control_plane.py` agora valida explicitamente o schema da
política, o modo, os orçamentos, a allowlist e os checkpoints obrigatórios.
Entradas inválidas, ferramentas desconhecidas, orçamento excedido e política
incompleta resultam em `deny_or_recommend_only`.

Cada decisão inclui SHA-256 canônico da requisição e da política para permitir
correlação e futura vinculação de uma aprovação à ação exata. Esses hashes não
são assinaturas e não impedem replay por si só. As quatro ações de alto impacto
(`modify_endpoint`, `isolate_network`, `quarantine_file` e
`suspend_process`) sempre exigem checkpoint humano; uma política não pode
remover essa exigência.

Validação:

```sh
python3 -m unittest discover -s tests -p 'test_aurion_agent_control_plane.py' -v
python3 aurion_agent_control_plane.py request.json --policy policies/agent-baseline.json --output decision.json
```

Mesmo quando a decisão é `eligible_for_separate_executor`, nenhum executor é
chamado. Autenticação real do operador, aprovação assinada, proteção contra
replay, persistência transacional, gateway de rede e sandbox ainda precisam ser
implementados e auditados antes de uso operacional.


## Incremento v3 — Gateway autenticado local

O \`aurion_agent_gateway.py\` fornece uma barreira HTTP local executável para
autenticar agentes por token Bearer (o servidor mantém somente hashes SHA-256),
validar JSON estrito, aplicar allowlist, limite de tamanho, rate limit, bloqueio
de replay e orçamento por agente serializado no processo. Cada decisão é gravada
em uma trilha append-only com encadeamento SHA-256; falha de auditoria resulta em
negação. Os registros não incluem tokens nem argumentos.

Validação e uso: consulte
[Gateway autenticado de agentes](AURION-AUTHENTICATED-AGENT-GATEWAY.md).

**Limite explícito:** o gateway autentica e aplica a política de admissão, mas não
executa ferramentas. O orçamento, rate limit e replay cache ainda são voláteis
entre reinícios. O serviço escuta em loopback por padrão; não exponha a porta
diretamente à Internet. O modo remoto exige proxy TLS confiável, configuração
explícita e controles de rede adicionais. Ainda não existe sandbox de sistema
operacional nem executor isolado. Portanto, esta versão não deve ser descrita
como firewall universal, EDR ou proteção operacional em tempo real.
