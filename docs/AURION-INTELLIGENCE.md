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


## CTI enrichment and HIED-style Risk Fusion

`aurion_cti_otx.py` performs optional hash-only lookups against AlienVault OTX. The operator must provide `AURION_OTX_API_KEY` and pass `--consent-hash-sharing`. Only SHA-256 indicators are sent; no sample files, paths or process metadata leave the host. The result captures OTX pulse count as a feature. An empty result is not proof of benignity.

`aurion_risk_fusion.py` fuses static engine features and optional CTI features. It retains the feature vector and emits an experimental score. The weights are not calibrated probabilities and must not be used as a standalone malware verdict or containment trigger.

```sh
export AURION_OTX_API_KEY="SUA_CHAVE_OTX"
python3 aurion_cti_otx.py caso/full-scan.json --consent-hash-sharing --output caso/otx.json
python3 aurion_risk_fusion.py caso/full-scan.json --cti caso/otx.json --output caso/risk-fusion.json
```

## Hybrid R-Sentry — five surfaces

`aurion_ransomware_sentry.py` evaluates normalized signals from file activity,
process lineage, memory pressure, filesystem pressure and network activity.
It defaults to Monitor. Even with `--mode enforce`, this version only returns
recommendations and never changes endpoint state. Its thresholds are
experimental and require validation with a labeled benign/malicious corpus.

```sh
python3 aurion_ransomware_sentry.py caso/events.jsonl --output caso/r-sentry.json
```

## Containment Receipt and pre-action gates

`aurion_containment_receipt.py` generates an auditable pre-action receipt.
It records explicit Enforce policy, confidence threshold, operator approval,
digital-twin simulation outcome, target reference hash and previous receipt
hash. Optional HMAC-SHA256 uses `AURION_RECEIPT_HMAC_KEY` from the environment.
The receipt is created before any external action; this module never executes
containment. A generic digital-twin result is not a validated endpoint
simulation, and no external executor is supplied in this increment.

```sh
export AURION_RECEIPT_HMAC_KEY="SEGREDO_FORTE_FORA_DO_REPOSITORIO"
python3 aurion_containment_receipt.py --case-id CASO-001 --action quarantine_file --target-ref sha256:HASH --mode monitor --output caso/receipt.json
python3 -m unittest discover -s tests -v
```

No receipt or score overrides the human operator. Wazuh, Velociraptor, osquery,
eBPF/BTF and memory forensics are not claimed as integrated by these modules.


## Agent Control Plane — Autonomy Budget e HITL

O `aurion_agent_control_plane.py` avalia pedidos normalizados de ferramentas
contra uma allowlist, custo de risco, orçamento de autonomia e checkpoints
human-in-the-loop. O padrão é `recommend_only`; política inválida, ferramenta
não autorizada, orçamento esgotado ou ação de alto impacto fazem fallback para
recomendação. O avaliador não invoca ferramentas.

```sh
python3 aurion_agent_control_plane.py request.json --output caso/agent-decision.json
python3 -m unittest discover -s tests -p 'test_aurion_agent_control_plane.py' -v
```

O modo `supervised` pode declarar uma solicitação elegível para um executor
separado, mas não executa a ação. Ações como quarentena, isolamento ou suspensão
de processo requerem checkpoint humano e política explícita. Não conecte um
executor até haver validação independente, testes de falha segura e recibos
obrigatórios.


## Guardian — monitoramento de arquivos

`aurion_guardian.py` acompanha diretórios selecionados por polling, detecta
arquivos novos/alterados e executa triagem estática pelo Intelligence Core.
Publica eventos JSONL no barramento local. Limites: polling não é instantâneo,
máximo de 10.000 caminhos e arquivos de até 32 MiB; não persiste como serviço,
não faz quarentena nem executa ações.

```sh
python3 aurion_guardian.py "$HOME/Downloads" "$HOME/Desktop" \
  --interval 10 --duration 3600 --bus caso/guardian-events.jsonl
```

## Quarentena reversível

`aurion_quarantine.py` oferece movimentação com criação exclusiva do destino e verificação SHA-256 de um arquivo regular para
diretório privado no mesmo filesystem. Exige SHA-256 confirmado, aprovação
explícita, modo Enforce, limiar de confiança e recibo HMAC verificado antes da
movimentação. Recusa links simbólicos, hard links, destino já existente e
diretório de quarentena não privado. A restauração é explícita e valida hash
antes e depois. O arquivo não é apagado.

A confiança fornecida pela pessoa operadora é uma declaração manual, não uma
probabilidade calibrada. O digital twin existente é genérico e não é usado
como substituto de uma simulação real de endpoint. Não há resposta automática.

```sh
export AURION_RECEIPT_HMAC_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
sha256sum arquivo-suspeito
python3 aurion_quarantine.py quarantine arquivo-suspeito \
  --quarantine-dir "$HOME/AURION-Quarantine" --case-id CASO-001 \
  --confirm-sha256 HASH_SHA256_COMPLETO --confidence 0.95 \
  --threshold 0.90 --operator-approved
```

Guarde a chave HMAC em local seguro e reutilize a mesma chave na restauração.
Não coloque a chave no repositório nem em relatórios. Preserve evidências e não
quarentene arquivos críticos sem análise humana.

## Command Dashboard

`web/index.html` é um painel local para importar JSON do Full Scan, Risk Fusion,
R-Sentry e registros de resposta. Apresenta inventário, alertas, arquivos,
processos e estado dos recibos. Não coleta telemetria, não conecta sensores e
não representa proteção em tempo real. Os dados são mantidos apenas na memória
da página.
