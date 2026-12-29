# Lions Sentinel — Linux endpoint observer

Lions Sentinel is an opt-in, local, read-only observer for Linux systems that expose `/proc` (including Endless OS).

## What it does

- Takes a one-time snapshot of process metadata (`pid`, process name, UID and executable basename).
- Reads TCP and TCP6 socket tables and attempts to associate socket inodes with process IDs through `/proc/<pid>/fd`.
- Optionally samples the endpoint for a bounded period and reports newly seen processes and TCP connections.
- Uses the existing `BehaviorEngine` only to correlate normalized metadata and emit review alerts such as a shell-associated network connection.

## What it does not do

- Does not read process command lines or raw process memory.
- Does not inspect packet payloads, decrypt traffic, or intercept communications.
- Does not kill processes, block connections, modify firewall rules, delete or quarantine files, install packages, request root access, or create a daemon.
- Does not prove that a process or connection is malicious. Alerts are heuristic and require human review.

## Run on Endless OS

From the cloned repository:

```bash
python3 aurion_sentinel.py --output "$HOME/lions-sentinel-report.json"
```

For a bounded observation lasting two minutes, sampling every two seconds:

```bash
python3 aurion_sentinel.py --watch-seconds 120 --interval 2 \
  --output "$HOME/lions-sentinel-watch.json"
```

The output file is created only if it does not already exist. Choose a different output name for each run. No `sudo` is required; restricted `/proc` entries may be omitted and reported as collection limitations.

## Reading the report

- `summary.tcp_connections_last_sample`: TCP sockets visible in the last sample.
- `summary.alerts`: heuristic signals that need review.
- `samples`: timestamped process and connection counts plus visible TCP metadata.
- `warnings`: partial collection caused by process exit races or permissions.
- `limitations`: sampling gaps and the read-only scope.

An empty alert list means only that no configured heuristic fired during the observation window. It is not a guarantee that the endpoint is clean.


## QIC bridge (integrated)

Cada novo processo/conexão observado após a amostra-base é normalizado como evento local e incluído em `events`. O Sentinel executa o correlacionador QIC em memória e incorpora o resultado em `qic_correlation`; as classes comportamentais do `BehaviorEngine` são preservadas como `findings` explicáveis. Nenhum evento é enviado para fora do computador. O relatório pode conter nomes de processos, caminhos e endereços IP locais/remotos; proteja o arquivo e compartilhe-o somente após revisão.

Para executar os testes de integração:

```bash
python3 -m unittest discover -s tests -p 'test_aurion_sentinel.py' -v
python3 -m unittest discover -s tests -p 'test_aurion_quantum_correlator.py' -v
```


## Identidade de processo e reutilização de PID

O inventário agora lê o campo `starttime` de `/proc/<pid>/stat` (campo 22) e o inclui nos eventos estruturados. Se o kernel reutilizar um PID durante a janela de observação, o Sentinel reconhece a nova instância quando ambos os valores de início estão disponíveis. Isso reduz confusões entre processos diferentes com o mesmo PID; quando o dado não está acessível, o Sentinel evita afirmar que houve reutilização.

## Métricas de cobertura da coleta

Cada amostra inclui `collection_metrics`, com a quantidade de entradas de processo examinadas e processos coletados, falhas de leitura por permissões/encerramento e indicação explícita quando o limite de processos ou de descritores por processo foi atingido. Quando um limite é atingido, a amostra recebe um aviso de cobertura parcial. Isso evita interpretar uma coleta limitada como inventário completo.

A enumeração de processos e descritores é limitada durante a iteração, evitando materializar listas potencialmente grandes antes de aplicar os limites. Os limites atuais são controles de segurança e previsibilidade, não metas de cobertura total.

## Limite global de leitura das tabelas TCP

A leitura de `/proc/net/tcp` e `/proc/net/tcp6` é feita em fluxo, com orçamento global de até `MAX_CONNECTIONS` registros examinados por amostra. O relatório informa `tcp_entries_examined`, `tcp_table_files_inaccessible` e `tcp_limit_reached` em `collection_metrics`. Quando o orçamento é alcançado, a amostra recebe um aviso de cobertura parcial. Linhas inválidas também consomem o orçamento, evitando que entradas malformadas provoquem leitura ilimitada.
