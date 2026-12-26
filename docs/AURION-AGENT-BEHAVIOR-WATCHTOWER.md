# AURION Agent Behavior Watchtower

## Finalidade

O módulo `aurion_agent_behavior_watch.py` faz análise offline de metadados
produzidos pelo gateway autenticado. Ele verifica primeiro a cadeia SHA-256 do
arquivo JSONL e só analisa os eventos se a integridade estrutural passar.

Ele procura quatro padrões determinísticos:

- `repeated_policy_denials`: repetição de pedidos negados por agente.
- `high_impact_tool_attempt`: tentativa de solicitar ferramentas de alto impacto
  que exigem aprovação humana.
- `tool_scope_expansion`: solicitação de várias classes de ferramentas.
- `request_burst`: concentração anormal de pedidos em uma janela temporal.

Os limites são configuráveis e o resultado é sempre uma indicação para revisão,
não uma atribuição automática de intenção maliciosa.

## Uso

Com o gateway gerando a trilha local:

```sh
python3 aurion_agent_behavior_watch.py ./case/gateway-audit.jsonl --output ./case/agent-behavior-report.json
```

Ajuste opcional dos limiares:

```sh
python3 aurion_agent_behavior_watch.py ./case/gateway-audit.jsonl --output ./case/agent-behavior-report.json --window-seconds 60 --deny-threshold 5 --burst-threshold 12
```

A saída é criada em modo exclusivo: um arquivo existente nunca é sobrescrito.
O analisador recusa links simbólicos, arquivos acima de 64 MiB, linhas acima de
16 KiB e mais de 250 mil eventos. Não envia telemetria, não acessa rede, não
executa agentes nem modifica o endpoint.

## Painel local

Abra `web/aurion-agent-behavior-watchtower.html` a partir do painel principal.
Importe o JSON de saída do analisador. O navegador valida o formato do relatório
para apresentação, mas a verificação criptográfica da cadeia ocorre no analisador
Python antes da geração do relatório.

## Correção de integração no gateway

A inicialização agora carrega a política passada por `--policy`, com limite de
64 KiB, rejeição de links simbólicos, JSON com chaves duplicadas recusadas e
validação de objeto. O arquivo systemd que aponta para
`/etc/aurion-gateway/policy.json` passa a entregar essa política ao avaliador.
Sem `--policy`, a política padrão permanece recommend-only.

## Limitações de segurança

- A análise cobre somente eventos que chegaram ao gateway e foram gravados.
  Um agente que opere fora dele permanece invisível.
- Heurísticas não são prova de ataque, intenção ou comprometimento.
- SHA-256 encadeado detecta alterações comuns, mas não impede que um administrador
  privilegiado reescreva toda a cadeia. Para resistência contra adulteração
  privilegiada, use armazenamento remoto append-only/WORM ou assinatura com chave
  protegida, fora do escopo deste incremento.
- O Watchtower não bloqueia, isola, encerra ou revoga agentes automaticamente.
- Não é um EDR, sandbox ou firewall universal de agentes.

## Testes

```sh
python3 -m unittest discover -s tests -p 'test_aurion_agent_behavior_watch.py' -v
python3 -m unittest discover -s tests -p 'test_aurion_agent_gateway.py' -v
python3 -m unittest discover -s tests -v
```
