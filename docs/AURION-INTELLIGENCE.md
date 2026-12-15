# AURION Intelligence Core

## Componentes

- \`aurion_intelligence.py\`: triagem estática paralela, hashing MD5/SHA-1/SHA-256,
  entropia de Shannon, parsing básico de seções PE/ELF, regras YARA opcionais,
  allowlist, correlator comportamental e ledger JSONL encadeado.
- \`aurion_watcher.py\`: observação de novos processos com psutil quando disponível
  e fallback para /proc. Não captura argumentos, conteúdo de rede nem encerra processos.
- \`aurion_intelligence.py\` não executa arquivos examinados e não realiza contenção.

## Comandos

\`\`\`sh
python3 aurion_intelligence.py ./arquivo1 ./arquivo2 --workers 4
python3 aurion_intelligence.py ./amostra --rules rules/aurion-heuristics.yar --output triagem.json
python3 aurion_watcher.py --interval 5 --duration 120
python3 aurion_watcher.py --duration 3600 --output processos.jsonl
python3 -m unittest discover -s tests -v
\`\`\`

YARA é opcional: instale \`yara-python\` no ambiente local e forneça um arquivo
de regras que você tenha revisado. Não baixamos regras nem atualizamos assinaturas
automaticamente. Sem a dependência, a análise heurística continua.

## Evidências

\`\`\`python
from aurion_intelligence import add_evidence, verify_ledger
add_evidence("caso-001/evidence.jsonl", "amostra.bin", "CASO-001")
print(verify_ledger("caso-001/evidence.jsonl"))
\`\`\`

O ledger é encadeado por hash e aberto em modo append. A verificação identifica
alterações, remoções e quebras na cadeia. Isso não torna o arquivo inviolável:
para maior garantia, mantenha cópias assinadas e backups em mídia separada ou
armazenamento WORM, com controle de acesso.

## Interpretação e limites

- Entropia >= 7.2 é apenas indicador de compressão/criptografia; não é veredito.
- Heurísticas textuais podem ter falsos positivos e não substituem análise dinâmica.
- MD5 e SHA-1 são mantidos apenas para compatibilidade; SHA-256 é a referência de integridade.
- O correlator consome eventos normalizados. Não há ainda captura eBPF neste incremento.
- O watcher usa polling e pode perder processos muito curtos. eBPF/BCC/libbpf exigem
  suporte de kernel, privilégios e revisão específica antes de habilitar.
- Nenhum bloqueio, quarentena ou encerramento automático é executado.
- O registro de caminho de origem e usuário do sistema é dado sensível; proteja os
  relatórios e use identificadores de caso sem dados pessoais desnecessários.

## Regras YARA incluídas

O arquivo `rules/aurion-heuristics.yar` traz regras textuais conservadoras para combinações de download/execução, linguagem de nota de extorsão e frases de manipulação de prompt. São heurísticas de triagem, não assinaturas de famílias específicas; podem produzir falsos positivos e devem ser validadas no seu ambiente antes de uso operacional.

## Orquestrador e barramento local

\`\`\`sh
python3 aurion_orchestrator.py scan ./pasta --bus caso/events.jsonl --workers 4
python3 aurion_orchestrator.py watch --bus caso/events.jsonl --interval 5 --duration 300
python3 aurion_orchestrator.py schedule ./pasta --bus caso/events.jsonl --interval 86400 --duration 172800
\`\`\`

O barramento é JSONL local com permissões restritas e append. O agendador usa
somente a biblioteca padrão. O comando watch consome o watcher e associa a
pontuação explicável aos eventos observados. A descoberta recursiva ignora links
simbólicos e limita a coleta a 10.000 arquivos por execução.

## Risk Graph (correlação explicável)

Gera um grafo JSON local a partir do barramento, relacionando endpoint, processos,
arquivos identificados por SHA-256 e categorias de achados. O export minimiza
dados: não inclui caminhos completos, argumentos de processo nem conteúdo dos arquivos.

```sh
python3 aurion_risk_graph.py --input caso/events.jsonl --output caso/risk-graph.json --case-id CASO-001
```

O grafo agrupa processos por nome e endpoint; por isso é uma visão de triagem,
não uma reconstrução forense definitiva de identidade de processo ou causalidade.
Linhas JSONL inválidas são contabilizadas. O arquivo de saída é criado em modo
exclusivo para evitar sobrescrever resultados anteriores.

## Explainable Anomaly Engine

O `aurion_anomaly_engine.py` faz triagem estatística offline do barramento JSONL.
Ele procura processos raros dentro da própria coleta e combina esses sinais com
pontuações de risco já presentes nos eventos. Cada alerta inclui razões legíveis,
um índice de evento e a ação `review_required`. Nenhuma resposta automática é
executada.

```sh
python3 aurion_anomaly_engine.py caso/events.jsonl --output caso/anomalies.json
python3 -m unittest discover -s tests -p 'test_aurion_anomaly_engine.py' -v
```

O mecanismo é determinístico e explicável; não é uma rede neural, não treina
um modelo e não prova intenção maliciosa. A raridade depende do tamanho e do
escopo da coleta: uma amostra pequena pode não produzir alertas de raridade.
O relatório não exporta caminhos completos nem argumentos de processo.

## Android Forensics (bugreport local)

O módulo `aurion_android_forensics.py` analisa um TXT ou ZIP de bugreport
exportado voluntariamente pelo proprietário do Android. Não conecta ao aparelho,
não tenta desbloqueá-lo, não contorna permissões e não acessa câmera, microfone,
mensagens ou arquivos privados de aplicativos.

```sh
python3 aurion_android_forensics.py bugreport.zip --output caso/android-triage.json
python3 -m unittest discover -s tests -p 'test_aurion_android_forensics.py' -v
```

O ZIP é lido sem extrair membros para o disco. Há limites de tamanho, quantidade
de membros e tamanho do relatório principal. A saída resume permissões sensíveis
concedidas por pacote e alguns indicadores explícitos de configuração (por
exemplo, ADB, SELinux e propriedades de boot), preservando o SHA-256 da origem.
Permissões concedidas e indicadores isolados não provam comprometimento; valide
a configuração com o responsável pelo dispositivo. O relatório de origem pode
conter dados pessoais e deve ser protegido.


## AURION Evidence Vault — integridade de arquivos

O Evidence Vault cria um manifesto local com SHA-256, tamanho e caminho relativo
para cada arquivo regular dentro de uma pasta de evidências. Não copia, executa,
renomeia nem altera os arquivos de origem. Links simbólicos são ignorados; há
limites configuráveis para quantidade e tamanho dos arquivos. O manifesto nunca
é sobrescrito.

```sh
python3 aurion_evidence_vault.py create ./caso/evidencias --case-id CASO-001 --output ./caso/CASO-001-manifest.json
python3 aurion_evidence_vault.py verify ./caso/CASO-001-manifest.json ./caso/evidencias
python3 -m unittest discover -s tests -p 'test_aurion_evidence_vault.py' -v
```

A verificação detecta arquivos alterados, ausentes, adicionados e manifestos
modificados. O resultado `intact` significa apenas que os arquivos listados
correspondem ao manifesto verificado naquele momento. O manifesto não é uma
assinatura digital nem garante imutabilidade: guarde uma cópia protegida,
assinada ou em mídia separada/WORM para elevar a confiança. Preserve também
originais e registre quem coletou, quando e sob qual autorização.


## AURION Timeline Intelligence

A Timeline Intelligence combina eventos do barramento JSONL, referências explícitas
do relatório de anomalias e indicadores do relatório Android em uma cronologia local.
Ordena somente horários válidos com fuso explícito. Registros sem horário confiável
permanecem ao final; indicadores Android não recebem horário inventado.

```sh
python3 aurion_timeline.py --events caso/events.jsonl --anomalies caso/anomalies.json --android caso/android-triage.json --case-id CASO-001 --output caso/timeline.json
python3 -m unittest discover -s tests -p 'test_aurion_timeline.py' -v
```

Os argumentos `--anomalies` e `--android` são opcionais. Referências de anomalia
são ligadas pelo índice do evento no mesmo barramento, não por suposição de identidade.
A saída registra SHA-256 dos arquivos de origem, minimiza dados pessoais e nunca
exporta caminhos completos ou argumentos. Correlação temporal não comprova
causalidade, autoria ou comprometimento. A saída é criada sem sobrescrever arquivos.
