# AURION Evidence Constellation

## Objetivo

A Evidence Constellation cruza relatórios locais do AURION e monta um grafo
explicável de evidências. Ela não repete a varredura: conecta resultados já
produzidos pelo Full Scan, File Scanner, Risk Fusion, Endpoint Scan, Event Bus
e Anomaly Engine.

## Uso

Na pasta do repositório, selecione os JSON/JSONL que deseja cruzar:

    python3 aurion_case_correlator.py \
      --input endpoint-report.json \
      --input full-scan.json \
      --input risk-fusion.json \
      --input aurion-events.jsonl \
      --input anomalies.json \
      --case-id CASO-001 \
      --output evidence-constellation.json

A opção --input pode ser repetida. O limite é 30 fontes de até 64 MiB cada.
A saída deve ser um arquivo novo; o programa recusa sobrescrever dados.

Abra web/aurion-evidence-constellation.html e importe
evidence-constellation.json para visualizar clusters, fontes e ligações.
O navegador não executa código de varredura nem envia telemetria.

## Regras de correlação

- SHA-256 idêntico: agrupa observações do mesmo conteúdo entre scanners.
- PID + fingerprint do caminho: conecta um processo observado no endpoint
  a evento de início do processo; PID pode ser reutilizado.
- Fingerprint de caminho: pode ligar um artefato ao caminho de executável;
  não prova que o conteúdo do arquivo permaneceu igual.
- Anomalia + evento: usa event_index somente quando há exatamente um
  barramento JSONL na entrada.
- Porta em escuta: agrupa endereço/porta/família idênticos entre snapshots;
  não classifica a porta como maliciosa.

A pontuação priority_score é apenas prioridade de revisão. Parte do maior
score/severidade reportado pela origem e acrescenta até 20 pontos quando
relatórios com conteúdo diferente também pontuam o mesmo SHA-256. Isso não prova
independência dos mecanismos que produziram os relatórios. Não é uma probabilidade nem
um veredito.

## Privacidade e segurança

A ferramenta é determinística, local e somente leitura. Não importa comandos,
não executa arquivos, não examina payloads de rede, não lê memória privada,
não mata processos, não bloqueia conexões, não remove nem coloca arquivos em
quarentena. Não faz requisições externas.

Caminhos completos extraídos de campos próprios não são incluídos na saída.
Para permitir comparação, o relatório registra apenas o nome-base e um
fingerprint SHA-256 do caminho; trechos livres de evidência são redigidos.
O SHA-256 da fonte identifica os bytes importados, mas não autentica o produtor
do relatório.

## Limitações

- Só aceita os schemas listados no código e JSONL aurion.event.v1.
- Relatórios podem estar incompletos, adulterados ou pertencer a momentos
  diferentes.
- PID pode ser reutilizado e caminhos podem apontar para conteúdo substituído.
- Correlação não comprova causalidade, autoria, invasão ou malware.
- Não é uma rede neural treinada, IA generativa, EDR nem proteção em tempo real.
