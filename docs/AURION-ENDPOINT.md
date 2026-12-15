# AURION Endpoint Scan

O `aurion_endpoint_scan.py` é o primeiro módulo de inventário local do
AURION Endpoint Defense. Ele coleta metadados básicos do Linux e gera JSON
para revisão humana.

## Uso

```bash
python3 aurion_endpoint_scan.py scan
python3 aurion_endpoint_scan.py scan --output endpoint-report.json
python3 -m unittest discover -s tests -p 'test_aurion_endpoint_scan.py' -v
python3 -m unittest discover -s tests -v
```

## Garantias

- Somente leitura: não executa comandos externos, não altera configurações,
  não encerra processos e não limpa arquivos.
- Não lê `/proc/PID/cmdline`, evitando registrar argumentos que podem conter
  tokens ou senhas.
- A saída contém inventário de processos, memória, partições e sockets TCP em
  estado LISTEN; não captura tráfego ou conteúdo de rede.
- Se o arquivo de saída já existir, o CLI recusa sobrescrevê-lo.

## Limitações

- É um snapshot, não um EDR nem monitoramento contínuo.
- Uma porta aberta, processo desconhecido ou uso alto de recursos não prova
  comprometimento.
- Acesso a metadados depende das permissões do usuário.
- Não há ainda YARA, eBPF, análise de APK, quarentena ou resposta automática.
  Esses componentes só devem ser adicionados com testes, escopo explícito e
  comportamento fail-safe.

## Próxima integração

O painel web deve importar o JSON como relatório de diagnóstico, mostrar
severidade e evidência sem transformar indicadores isolados em veredito de
malware. A cadeia de custódia existente continua separada do inventário do host.
