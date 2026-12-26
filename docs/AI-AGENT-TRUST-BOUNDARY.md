# AURION Agent Trust Boundary

## Objetivo

Definir uma fronteira verificável entre um agente de IA e os recursos que ele pode
consultar ou alterar. O objetivo não é confiar no texto produzido pelo modelo:
é limitar tecnicamente o que cada identidade pode fazer, registrar cada decisão
e exigir aprovação humana antes de efeitos relevantes.

## Arquitetura-alvo

1. **Identidade por agente** — cada agente recebe uma identidade distinta; nada
   de chave compartilhada entre agentes ou usuários.
2. **Policy-as-code** — política versionada, revisada por pull request e com
   negação por padrão. A política de exemplo está em
   `policies/agent-baseline.json`.
3. **Tool gateway** — todas as chamadas passam por um mediador que valida
   identidade, ferramenta, argumentos, escopo, destino e orçamento. Agentes
   não recebem credenciais privilegiadas diretamente.
4. **Separação de dados e instruções** — páginas, e-mails, documentos, resultados
   de ferramentas e conteúdo RAG são dados não confiáveis. Eles nunca podem
   alterar a política ou substituir instruções de controle.
5. **Execução isolada** — tarefas de análise rodam em sandbox descartável, com
   sistema de arquivos mínimo, rede negada por padrão, limites de CPU/memória,
   tempo e tamanho.
6. **Aprovação humana (HITL)** — escrita externa, mensagens, publicação,
   alteração de endpoint, isolamento de rede, quarentena e encerramento de
   processos exigem uma aprovação vinculada ao resumo exato da ação.
7. **Auditoria encadeada** — registrar request ID, identidade, hash da política,
   ferramenta, argumentos redigidos, decisão, aprovador e resultado. A cadeia
   hash evidencia alteração, mas não substitui assinatura nem armazenamento
   imutável.
8. **Revogação** — permitir suspender a identidade, invalidar credenciais e
   cancelar sessões sem depender do agente cooperar.

## Ciclo de decisão recomendado

`request → authenticate → normalize → authorize → budget → human checkpoint → execute isolated → verify → audit`

Qualquer erro, timeout, política ausente, ferramenta desconhecida, identidade
inválida ou orçamento esgotado deve resultar em `deny/recommend_only`.
A aprovação deve ser curta, específica e não reutilizável: aprovar uma ação
não autoriza outras chamadas nem argumentos diferentes.

## Contrato de segurança para o gateway futuro

- Não aceitar nomes de ferramentas fornecidos livremente pelo modelo.
- Mapear cada ferramenta a um identificador interno e esquema de argumentos.
- Validar caminhos com resolução segura; bloquear traversal, symlinks e
  caminhos fora do escopo autorizado.
- Aplicar allowlist de domínio e bloquear IPs privados/loopback quando a tarefa
  exigir internet pública, prevenindo SSRF.
- Redigir tokens, cabeçalhos, cookies e dados pessoais dos logs.
- Usar idempotency key e limite de taxa para ações externas.
- Não executar shell arbitrário como ferramenta genérica.
- Não permitir que o agente aprove a própria ação.
- Não confundir score heurístico com autorização.

## Estado real no repositório

- **Implementado:** análise estática offline de manifestos em
  `aurion_ai_agent_guard.py`.
- **Implementado:** avaliação de orçamento, allowlist e checkpoints em
  `aurion_agent_control_plane.py`. O avaliador não invoca ferramentas.
- **Adicionado nesta etapa:** política JSON conservadora de referência.
- **Ainda não implementado:** gateway em runtime, sandbox, identidade de agente,
  revogação de credenciais, execução isolada, integração MCP interceptada e
  auditoria remota. Portanto, esta documentação e o JSON não protegem sozinhos
  um agente em execução.

## Plano de validação antes de ativar execução

1. Testes negativos para ferramenta desconhecida, argumentos inválidos,
   orçamento esgotado e política adulterada.
2. Casos sintéticos de prompt injection em documentos e respostas de ferramentas.
3. Testes de path traversal, symlink, SSRF, replay e escalada de privilégio.
4. Verificação de que a aprovação está vinculada ao hash exato da requisição.
5. Simulação de falha do gateway: deve negar, nunca liberar.
6. Revisão independente e testes em laboratório antes de qualquer piloto.

O desenho é local-first e sem telemetria por padrão. Integrações externas futuras
devem ser opt-in, com escopo mínimo e custos explicitamente apresentados.
