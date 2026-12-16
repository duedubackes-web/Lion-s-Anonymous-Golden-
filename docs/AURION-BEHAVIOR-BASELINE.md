# AURION Behavior Baseline

Módulo offline de detecção de desvios comportamentais. Aprende frequências
agregadas de tipos de eventos, nomes de processos e relações pai-filho a partir
de um JSONL de referência fornecido pelo operador. Compara uma coleta posterior
e explica os desvios encontrados.

## Treinar a referência

Escolha uma coleta representativa, autorizada e feita em um ambiente conhecido:

```sh
python3 aurion_behavior_baseline.py train caso/referencia.jsonl \
  --label "estacao-de-trabalho" --output caso/baseline.json
```

## Comparar uma coleta

```sh
python3 aurion_behavior_baseline.py score caso/baseline.json caso/atual.jsonl \
  --output caso/drift-report.json
python3 -m unittest discover -s tests -p 'test_aurion_behavior_baseline.py' -v
```

O relatório é criado sem sobrescrever arquivos existentes. O modelo armazena
somente contagens agregadas; não retém caminhos, PIDs, argumentos ou conteúdo.
Processos novos, relações pai-filho novas e alterações de frequência são
sinalizados para revisão humana. Não há bloqueio, encerramento de processos,
quarentena nem alteração de configurações.

**Limitações:** não é uma rede neural treinada nem um veredito de malware.
A linha de base depende da qualidade e representatividade da coleta inicial.
Atualizações legítimas podem gerar desvios. Use a comparação como triagem e
valide cada achado com contexto e evidências independentes.
