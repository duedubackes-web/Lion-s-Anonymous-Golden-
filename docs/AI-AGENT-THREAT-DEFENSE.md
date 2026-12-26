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
