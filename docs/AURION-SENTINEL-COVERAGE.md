# Lions Sentinel — avaliação conservadora de cobertura

O Sentinel coleta metadados locais de processos e sockets TCP. Uma coleta pode
ser incompleta por permissões, encerramento de processos durante a leitura ou
limites de segurança. A ausência de alertas não significa que o computador está
livre de ameaças.

O módulo `aurion_sentinel_coverage.py` transforma as métricas declaradas no
relatório em três estados:

- `observed`: as métricas obrigatórias existem e não declaram limites ou
  leituras inacessíveis. Isso descreve a coleta, não a segurança do host.
- `partial`: algum limite foi atingido, houve leitura inacessível ou uma
  métrica obrigatória está ausente/inválida.
- `unknown`: não há métricas utilizáveis para avaliar a amostra.

## Uso

Gere primeiro um relatório com o Sentinel:

```sh
python3 aurion_sentinel.py --output "$HOME/lions-sentinel-report.json"
```

Avalie a cobertura:

```sh
python3 aurion_sentinel_coverage.py "$HOME/lions-sentinel-report.json"
```

Para salvar em um arquivo novo:

```sh
python3 aurion_sentinel_coverage.py "$HOME/lions-sentinel-report.json" --output "$HOME/lions-sentinel-coverage.json"
```

O arquivo de saída não é sobrescrito. O avaliador aceita JSON de até 8 MiB e
até 2000 amostras, não altera o relatório original e não transmite dados.

## Limitações

A avaliação só verifica métricas presentes no relatório; não verifica
integridade do kernel, não captura pacotes, não detecta todos os ataques e não
substitui antivírus, EDR ou análise humana. Eventos muito breves podem ocorrer
entre amostras. Não use o estado `observed` como selo de que o dispositivo está
seguro.
