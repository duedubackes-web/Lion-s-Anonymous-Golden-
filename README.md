# Lion's Anonymous Golden

Ferramenta local para triagem de registros AVC do SELinux. Agrupa ocorrências pelo tipo de origem, pelo tipo de destino, pela classe do objeto, pelas permissões e pelo modo registrado. Os grupos mais recorrentes aparecem primeiro.

## Executar

Requer Python 3.9 ou posterior. A ferramenta usa a biblioteca padrão do Python.

```sh
python3 avc_review.py exemplo.log
python3 avc_review.py exemplo.log --format aurion --asset "Portal" > eventos.json
```

Substitua `exemplo.log` por um export bruto de auditoria autorizado. A entrada aceita registros AVC e USER_AVC com campos `scontext`, `tcontext` e `tclass`. Use `-` para ler a entrada padrão.

- **report** lista as ocorrências por grupo e o primeiro e último horário observado.
- **aurion** exporta um evento por grupo com horário válido para importar em **Aurion Evidências → Linha do tempo**.

Em registros com `permissive=1`, a decisão foi observada em modo permissivo. A recorrência por grupo ajuda a priorizar a conferência do contexto, da configuração do serviço e da política aplicável. A ferramenta somente lê os logs e produz relatórios.

## Testar

```sh
python3 -m unittest discover -s tests -v
```

## Referência

[SELinuxProject/selinux — Fix Policy Problems](https://github.com/SELinuxProject/selinux/wiki/Fix-Policy-Problems)

## Processamento em lote

```sh
python3 avc_batch.py exemplo.log --output caso.zip --asset "Portal"
```

Informe vários caminhos para processar mais de um log. O ZIP contém:

- `provenance.json` com o SHA-256 dos bytes analisados, o tamanho do arquivo, as contagens e os caminhos dos resultados.
- `reports/` com um relatório por entrada processada.
- `aurion/` com arquivos JSON prontos para importar na linha do tempo. Cada parte respeita os limites do importador.

Uma falha de leitura aparece no manifesto e resulta no código de saída 2. Os relatórios das entradas válidas continuam disponíveis. Escolha um caminho de saída novo em um sistema de arquivos que suporte links físicos, como ext4 ou NTFS. O lote preserva o arquivo existente quando o nome já está em uso.

Referência de arquitetura: [Apache NiFi — Data Provenance](https://nifi.apache.org/nifi-docs/user-guide.html#data-provenance).

## Painel local do Aurion Cyber

Abra `web/index.html` no navegador para acessar Triagem de logs web, Central de evidências, Senhas e histórico Git e Simulador Enigma. O analisador SELinux continua disponível pela linha de comando. Para cruzar dados, exporte os eventos da triagem web ou do lote SELinux e importe o JSON na Central de evidências.

O laboratório do painel verifica SHA-256 com dois vetores conhecidos. Ele mede 21 chamadas por tamanho após uma chamada de aquecimento e exporta as amostras e medianas. O tempo inclui a chamada à Web Crypto e pode variar conforme navegador e hardware. Nenhum arquivo pessoal é usado no benchmark. Se o navegador restringir Web Crypto ao abrir o HTML local, execute `python3 -m http.server 8000 --bind 127.0.0.1 --directory web` e abra `http://127.0.0.1:8000/`.

Referência para o desenho do laboratório: [nsacyber/simon-speck-supercop](https://github.com/nsacyber/simon-speck-supercop).

Identificador do projeto: `7x77`.

## Investigação de arquivos

No painel Aurion, abra **Investigação de arquivos**. Os botões identificam formatos por assinatura binária, verificam SHA-256 com uma referência opcional e exportam um evento para a Central de evidências. Arquivos são processados localmente, até 32 MiB, sem execução ou extração de conteúdo. A identificação é preliminar. Use o exemplo sintético para testar.

O visualizador hexadecimal lê apenas a janela solicitada de até 256 bytes. É possível navegar por páginas e saltar para um deslocamento decimal ou hexadecimal. O relatório continua exportando os dados de triagem, sem anexar a janela de bytes.

## Inventário de serviços

No painel web, importe duas coletas JSON do mesmo ambiente. O comparador identifica adições, remoções e mudanças no serviço declarado por ativo, porta e transporte. Campos ausentes de transporte formam uma chave própria. Use duas coletas com o mesmo formato e escopo. A exportação é compatível com a linha do tempo da Central de Evidências.

## Mesa de fontes

Registre o link público, as datas de origem e publicação, o achado e sua verificação. Salve o dossiê JSON para retomar o trabalho. A importação mescla por URL e atualiza registros coincidentes. Exporte os resultados filtrados para a linha do tempo. A página não recupera documentos automaticamente.

## Revisão de runtimes Java

Use `python3 java_review.py inventario.json catalogo.json --format aurion > eventos-java.json` para revisar metadados já coletados e encaminhar os resultados para a Central de Evidências.

Os dois arquivos devem conter listas JSON. Cada registro requer `vendor`, `runtime`, `arch` e `build`. No inventário, inclua `asset`. No catálogo, inclua `reference` com o boletim ou registro de aprovação consultado pela equipe.

A revisão compara o build completo com o catálogo fornecido. Se houver correspondência, o relatório registra a referência. Sem correspondência, pede revisão. O resultado representa a cobertura do catálogo e não determina se um runtime é vulnerável.

Referência para triagem do Java4Shell: [CISA — CVE-2026-114938](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/4332a87).

## Integração com Visual Studio Code e Codex

Abra `web/aurion-integracoes.html` no navegador para ver os links oficiais, as etapas de conexão e um prompt inicial para o Codex. No VS Code, use **File → Open Folder…** e selecione a pasta local do repositório; depois abra o painel Codex e entre com sua conta ChatGPT. Não é necessário inserir uma API key para autenticação com ChatGPT. A extensão pode editar somente a pasta aberta, conforme as permissões e aprovações configuradas.

O workflow `.github/workflows/tests.yml` executa a suíte de testes em Python 3.11, 3.12 e 3.13 em cada push para `main` e em pull requests. O repositório é público; o workflow não exige secrets, serviços externos pagos nem envia os arquivos de evidência para terceiros.


## AURION Endpoint Defense — diagnóstico Linux

O primeiro módulo de inventário local está disponível em `aurion_endpoint_scan.py`.
Ele coleta metadados de processos, memória, partições e sockets TCP em estado
LISTEN. A coleta é somente leitura e não lê argumentos de processos, não
encerra tarefas, não altera configurações e não limpa caches.

```sh
python3 aurion_endpoint_scan.py scan
python3 aurion_endpoint_scan.py scan --output endpoint-report.json
python3 -m unittest discover -s tests -p 'test_aurion_endpoint_scan.py' -v
```

Para visualizar um relatório no painel, abra `web/aurion-scanner.html`,
gere o JSON no terminal e importe o arquivo localmente. O navegador não executa
o scanner nem envia o relatório para um servidor.

Escopo e limitações: [docs/AURION-ENDPOINT.md](docs/AURION-ENDPOINT.md).
Este módulo é um inventário inicial, não um antivírus/EDR e não determina que
um processo ou uma porta sejam maliciosos.


## AURION Intelligence Core

Triagem estática paralela, hashes múltiplos, entropia PE/ELF, YARA opcional,
correlação comportamental e cadeia de custódia encadeada:

```sh
python3 aurion_intelligence.py ./amostra1 ./amostra2 --workers 4
python3 aurion_intelligence.py ./amostra --rules ./regras-locais.yar
python3 aurion_watcher.py --interval 5 --duration 120
python3 -m unittest discover -s tests -v
```

Consulte [docs/AURION-INTELLIGENCE.md](docs/AURION-INTELLIGENCE.md) para limites,
privacidade e interpretação. O watcher usa psutil quando instalado e fallback
/proc; não é eBPF e não substitui um EDR. A camada YARA é opcional e usa regras
locais explicitamente fornecidas pelo operador.

O orquestrador local publica resultados em um barramento JSONL e agenda varreduras
sem serviços externos:

```sh
python3 aurion_orchestrator.py scan ./pasta --bus caso/events.jsonl --workers 4
python3 aurion_orchestrator.py watch --bus caso/events.jsonl --interval 5 --duration 300
python3 aurion_orchestrator.py schedule ./pasta --bus caso/events.jsonl --interval 86400 --duration 172800
```

Regras YARA heurísticas iniciais: `rules/aurion-heuristics.yar`.
Painel visual: abra `web/aurion-intelligence.html`.

## Triagem estatística de anomalias

O AURION também pode revisar o barramento local e destacar eventos raros ou
com sinais de risco, explicando cada motivo. O mecanismo é offline e não executa
ações no endpoint:

```sh
python3 aurion_anomaly_engine.py caso/events.jsonl --output caso/anomalies.json
```

O relatório exige um caminho de saída novo e marca os achados como
`review_required`. É uma priorização estatística, não uma confirmação de ataque.

## Android Forensics — triagem de bugreport

O módulo lê um relatório TXT/ZIP exportado voluntariamente pelo proprietário do
Android, sem conexão ao aparelho e sem extração de arquivos do ZIP:

```sh
python3 aurion_android_forensics.py bugreport.zip --output caso/android-triage.json
python3 -m unittest discover -s tests -p 'test_aurion_android_forensics.py' -v
```

Ele resume permissões sensíveis concedidas e indicadores explícitos de
configuração. Não desbloqueia dispositivos, não contorna controles e não acessa
dados privados de aplicativos. Veja [a documentação técnica](docs/AURION-INTELLIGENCE.md).


## AURION Evidence Vault — integridade de evidências

Crie e verifique um manifesto SHA-256 local sem copiar ou modificar os originais:

```sh
python3 aurion_evidence_vault.py create ./caso/evidencias --case-id CASO-001 --output ./caso/CASO-001-manifest.json
python3 aurion_evidence_vault.py verify ./caso/CASO-001-manifest.json ./caso/evidencias
python3 -m unittest discover -s tests -p 'test_aurion_evidence_vault.py' -v
```

Detecta alterações, remoções, adições e adulteração do manifesto. Não substitui
assinatura digital nem armazenamento imutável; proteja uma cópia independente.


## AURION Timeline Intelligence

Gere uma cronologia local a partir do barramento, com referências explícitas aos
achados de anomalia e aos indicadores Android:

```sh
python3 aurion_timeline.py --events caso/events.jsonl --anomalies caso/anomalies.json --android caso/android-triage.json --case-id CASO-001 --output caso/timeline.json
python3 -m unittest discover -s tests -p 'test_aurion_timeline.py' -v
```

Horários ausentes ou inválidos não são inventados; aparecem ao final da cronologia.
A correlação não prova causalidade nem comprometimento.


## AURION Full Scan — varredura local integrada

O Full Scan combina a triagem estática de arquivos com um snapshot de RAM,
processos e sistemas de arquivos. Informe explicitamente as pastas que deseja
examinar:

```sh
python3 aurion_full_scan.py ~/Downloads ~/Documents --output aurion-full-report.json
python3 aurion_full_scan.py /caminho/da/pasta --rules rules/aurion-heuristics.yar --output caso/full-scan.json
python3 -m unittest discover -s tests -p 'test_aurion_full_scan.py' -v
```

A varredura é local e somente leitura: não executa, apaga, limpa, coloca em
quarentena nem modifica arquivos. Ignora links simbólicos, limita a coleta a
10.000 arquivos e a análise individual a 32 MiB. RAM é observada por métricas
e metadados, não por despejo da memória privada de processos. É uma camada de
triagem defensiva, ainda não um antivírus completo nem proteção em tempo real.


## CTI + HIED Risk Fusion + Hybrid R-Sentry

### 1. CTI OTX (opt-in)

Only SHA-256 hashes are sent to AlienVault OTX. No sample, path, user or process data is uploaded. A key and explicit consent flag are required:

```sh
export AURION_OTX_API_KEY="SUA_CHAVE_OTX"
python3 aurion_cti_otx.py aurion-full-report.json --consent-hash-sharing --output caso/otx.json
```

### 2. Risk Fusion

```sh
python3 aurion_risk_fusion.py aurion-full-report.json --cti caso/otx.json --output caso/risk-fusion.json
```

Fusion preserves its feature vector and uses CTI as a bounded feature, not a verdict. Weights are experimental and require labeled datasets/calibration.

### 3. Hybrid R-Sentry

Consumes normalized JSONL from approved sensors and evaluates five surfaces: file activity, process lineage, memory pressure, filesystem pressure and network activity.

```sh
python3 aurion_ransomware_sentry.py caso/events.jsonl --output caso/r-sentry.json
```

Monitor is default. Even if `--mode enforce` is supplied, this detector only recommends; it never executes endpoint actions.

### 4. Containment Receipt

```sh
export AURION_RECEIPT_HMAC_KEY="SEGREDO_FORTE_GUARDADO_FORA_DO_REPOSITORIO"
python3 aurion_containment_receipt.py --case-id CASO-001 --action quarantine_file --target-ref sha256:HASH --mode monitor --output caso/receipt.json
```

The receipt records policy gates, a generic digital-twin simulation, previous receipt hash and optional HMAC-SHA256. This implementation never performs containment. The digital twin is a conservative placeholder, not a validated replica of the endpoint. A separate executor is intentionally not included.


## Agent Control Plane — autonomy budget + HITL

O avaliador aplica allowlist de ferramentas, orçamento de autonomia e checkpoints
human-in-the-loop. O padrão é recommend-only. Nenhuma ferramenta é invocada:

```sh
python3 aurion_agent_control_plane.py request.json --output caso/agent-decision.json
python3 -m unittest discover -s tests -p 'test_aurion_agent_control_plane.py' -v
```

Para uma política supervisionada, forneça um JSON de política revisado com
`mode: supervised`, allowlist explícita e orçamento. Mesmo quando a avaliação
retorna elegibilidade, a execução depende de um executor separado, ainda não
incluído. Ações de impacto elevado exigem checkpoint humano.


## AURION Guardian — monitoramento local de arquivos

Observa pastas explicitamente escolhidas por polling e examina arquivos novos ou
alterados com o Intelligence Core. Gera alertas JSONL localmente; não é proteção
instantânea nem serviço persistente.

```sh
python3 aurion_guardian.py "$HOME/Downloads" "$HOME/Desktop" \
  --interval 10 --duration 3600 --bus caso/guardian-events.jsonl
```

## Quarentena reversível com recibo HMAC

A quarentena só movimenta um arquivo regular escolhido pelo operador. Exige
SHA-256 confirmado, aprovação explícita, score/confiança informado pelo operador,
recibo HMAC e movimentação no mesmo sistema de arquivos com criação exclusiva do destino e verificação SHA-256 antes de remover a origem. Não apaga o
arquivo e permite restauração com verificação do hash. Links simbólicos e
hard links são recusados.

```sh
export AURION_RECEIPT_HMAC_KEY="$(python3 -c 'import secrets; print(secrets.token_hex(32))')"
# Guarde a chave com segurança e reutilize a mesma chave para restaurar.
sha256sum arquivo-suspeito
python3 aurion_quarantine.py quarantine arquivo-suspeito \
  --quarantine-dir "$HOME/AURION-Quarantine" --case-id CASO-001 \
  --confirm-sha256 HASH_SHA256_COMPLETO --confidence 0.95 \
  --threshold 0.90 --operator-approved
python3 aurion_quarantine.py restore "$HOME/AURION-Quarantine/HASH_SHA256_COMPLETO" \
  --destination "$HOME/arquivo-restaurado" --confirm-sha256 HASH_SHA256_COMPLETO
```

A confiança é uma avaliação do operador, não uma probabilidade produzida pelo
motor. Não use quarentena para arquivos do sistema, arquivos em uso crítico ou
evidências que precisem permanecer intactas; preserve uma cópia forense antes
de qualquer movimentação.

## Defense Hub — central de varredura integrada

O Defense Hub conecta o Full Scan existente a um relatório executivo único:
triagem estática de arquivos, inventário de endpoint, contagem de achados por
severidade/categoria e inventário honesto das ferramentas disponíveis. Ele não
confunde ferramenta instalada com ferramenta executada.

```sh
python3 aurion_defense_hub.py ~/Downloads ~/Documents --output aurion-defense-report.json
python3 aurion_defense_hub.py ./pasta --rules rules/aurion-heuristics.yar --max-files 10000
python3 -m unittest discover -s tests -v
```

A saída é somente leitura e local. O Hub não executa amostras, não apaga nem
coloca arquivos em quarentena, não encerra processos e não transmite telemetria.
ClamAV, ADB e smartctl são identificados como capacidades opcionais, mas não
são acionados automaticamente. Um relatório sem achados não garante ausência
de comprometimento; revise alertas e limitações antes de qualquer resposta.

## Command Dashboard

Abra `web/index.html` localmente e importe os relatórios JSON gerados pelos
módulos. A interface processa os dados no navegador, sem enviar telemetria.
Importar um relatório não ativa monitoramento em tempo real.


## Neural-inspired Behavior Intelligence — baseline offline explicável

O módulo de linha de base comportamental compara uma coleta de referência com uma coleta atual, destacando processos novos, relações pai-filho inéditas e desvios de frequência. É estatística determinística explicável, não uma rede neural treinada nem confirmação de malware.

```sh
python3 aurion_behavior_baseline.py train caso/referencia.jsonl --label "estacao-de-trabalho" --output caso/baseline.json
python3 aurion_behavior_baseline.py score caso/baseline.json caso/atual.jsonl --output caso/drift-report.json
python3 -m unittest discover -s tests -p 'test_aurion_behavior_baseline.py' -v
```

O modelo guarda apenas frequências agregadas, sem caminhos, PIDs, argumentos ou conteúdo. Os achados exigem revisão humana e não executam contenção. Documentação: docs/AURION-BEHAVIOR-BASELINE.md. Painel local: web/aurion-baseline.html.


## AURION AI Guardian — auditoria de agentes e MCP

Auditoria estática local de configurações JSON para identificar possíveis credenciais embutidas, permissões amplas de arquivos, saída de rede irrestrita, dependências sem versão fixada e ferramentas de execução ou alteração externa. Não conecta a agentes nem executa ferramentas.

```sh
python3 aurion_ai_guardian.py caminho/agent-config.json --output caso/ai-agent-audit.json
python3 -m unittest discover -s tests -p 'test_aurion_ai_guardian.py' -v
```

Valores semelhantes a segredos são omitidos do relatório. O scanner é heurístico e não substitui validação das permissões efetivas ou monitoramento em runtime. Consulte [docs/AURION-AI-GUARDIAN.md](docs/AURION-AI-GUARDIAN.md).


## AURION Maintenance & Integrity Guard

Diagnóstico de RAM/disco, limpeza conservadora de caches antigos e proteção
de arquivos por SHA-256. O modo padrão é somente leitura:

\`\`\`sh
python3 aurion_maintenance.py inspect
python3 aurion_maintenance.py plan --days 30 --output cleanup-plan.json
python3 aurion_maintenance.py protect /caminho/arquivo-importante --output protected-manifest.json
python3 aurion_maintenance.py verify protected-manifest.json --output integrity-report.json
python3 -m unittest discover -s tests -p 'test_aurion_maintenance.py' -v
\`\`\`

A limpeza considera apenas arquivos antigos dentro do cache do usuário e,
após confirmação explícita, move-os para quarentena recuperável. Não apaga
arquivos pessoais, não desinstala jogos, não altera arquivos do sistema e não
faz limpeza artificial de RAM. Consulte [docs/AURION-MAINTENANCE.md](docs/AURION-MAINTENANCE.md).


## AURION Offline File Scanner

Varredura estática local, somente leitura, com SHA-256, divergência entre
extensão/cabeçalho, dupla extensão, EICAR de teste e YARA opcional com regras
locais confiáveis. Não executa nem remove arquivos:

\`\`\`sh
python3 aurion_file_scanner.py "$HOME/Downloads" --output scan-report.json
python3 -m unittest discover -s tests -v
\`\`\`

Consulte [docs/AURION-FILE-SCANNER.md](docs/AURION-FILE-SCANNER.md) para limites e
uso de YARA/blocklist.


## AURION Device Health — bateria e energia

Diagnóstico somente leitura para Linux e Android autorizado via ADB:

```sh
python3 aurion_device_health.py linux --output device-health-linux.json
adb devices
python3 aurion_device_health.py android --output device-health-android.json
python3 -m unittest discover -s tests -p 'test_aurion_device_health.py' -v
```

No Linux, coleta capacidade cheia/de projeto, ciclos, temperatura, tensão, consumo e autonomia aproximada quando disponíveis em sysfs. No Android, lê somente `adb shell dumpsys battery`; não inventa ciclos nem saúde química quando o sistema não os fornece. Não executa reparos ou testes SMART. Consulte [docs/AURION-DEVICE-HEALTH.md](docs/AURION-DEVICE-HEALTH.md).


## AURION Hardware Health — RAM, temperatura, discos e SMART

Triagem Linux local, somente leitura:

```sh
python3 aurion_hardware_health.py --output hardware-health.json
python3 aurion_hardware_health.py --smart --output hardware-smart.json
python3 -m unittest discover -s tests -p 'test_aurion_hardware_health.py' -v
```

A consulta SMART é opcional, usa smartctl -a -j e não executa autotestes. Consulte [docs/AURION-HARDWARE-HEALTH.md](docs/AURION-HARDWARE-HEALTH.md) e o painel [web/aurion-hardware-health.html](web/aurion-hardware-health.html).


## AURION Evidence Constellation — correlação explicável entre módulos

Cruza relatórios locais de Full Scan, File Scanner, Risk Fusion, Endpoint Scan,
Event Bus e Anomaly Engine. Agrupa SHA-256 idênticos, relaciona processo/evento
por PID + fingerprint do caminho e apresenta a base de cada ligação:

    python3 aurion_case_correlator.py \
      --input endpoint-report.json \
      --input full-scan.json \
      --input risk-fusion.json \
      --input aurion-events.jsonl \
      --input anomalies.json \
      --case-id CASO-001 \
      --output evidence-constellation.json
    python3 -m unittest discover -s tests -p 'test_aurion_case_correlator.py' -v

Abra web/aurion-evidence-constellation.html e importe o JSON gerado.
A ferramenta é local, determinística e somente leitura. O score é prioridade
de revisão, não probabilidade ou veredito; veja
docs/AURION-EVIDENCE-CONSTELLATION.md.


## AURION Cloud Security Console

Abra https://aurion-guardian.vercel.app/aurion-cloud-console.html depois da
publicação. No Linux (Endless OS incluído), o modo guiado é:

    bash aurion-start.sh

O iniciador abre perguntas simples, salva o relatório em Documents/AURION-Reports
e abre a central hospedada. Requer Bash e Python 3.10+; Zenity, ADB e smartctl
são opcionais. Não usa sudo, não instala pacotes, não cria serviços persistentes
e não transmite o relatório.

Modo manual, sem varredura de conteúdo de arquivos:

    python3 aurion_cloud_bundle.py --output aurion-security-report.json

Para incluir uma pasta escolhida explicitamente:

    python3 aurion_cloud_bundle.py --root "$HOME/Downloads" --max-files 500 --output aurion-security-report.json

O inventário Linux inclui distribuição, kernel, arquitetura, CPU, memória,
temperatura, armazenamento, bateria e processos. Opcionalmente, --android
inclui bateria e triagem restrita de propriedades de segurança de um Android
autorizado via ADB; --smart consulta SMART em modo leitura. O Android não tem
varredura de aplicativos nesta etapa. Importe o JSON no painel: ele é processado
localmente e não é enviado automaticamente. Veja docs/AURION-CLOUD-CONSOLE.md.


## AURION Browser Cache Care e Performance Advisor

No Linux, o Browser Cache Care inventaria somente diretórios allowlist de cache
do Chrome, Chromium, Brave e Edge. Não acessa cookies, senhas, histórico,
extensões, favoritos, sessões ou bancos de dados do perfil. Primeiro gere e
revise o plano; feche os navegadores antes de aplicar. Os arquivos são movidos
para quarentena recuperável, nunca apagados permanentemente:

    python3 aurion_browser_cache.py plan --output browser-cache-plan.json
    python3 aurion_browser_cache.py apply browser-cache-plan.json --confirm QUARANTINE_BROWSER_CACHE --output browser-cache-result.json

O Performance Advisor coleta amostras de CPU, carga, memória, frequências
disponíveis e processos, sugerindo ações sem alterar o sistema:

    python3 aurion_performance.py --interval 0.5
    python3 -m unittest discover -s tests -p 'test_aurion_browser_cache.py' -v
    python3 -m unittest discover -s tests -p 'test_aurion_performance.py' -v

Não executa overclock, undervolt, encerramento de processos, troca de governor
ou limpeza artificial de RAM. Veja [web/aurion-browser-cache.html](web/aurion-browser-cache.html)
e [docs/CROSS-PLATFORM-DEFENSE.md](docs/CROSS-PLATFORM-DEFENSE.md).



## AURION Agent Trust Boundary — arquitetura de defesa para agentes de IA

Política conservadora de referência em `policies/agent-baseline.json` e
arquitetura de fronteira de confiança em
[docs/AI-AGENT-TRUST-BOUNDARY.md](docs/AI-AGENT-TRUST-BOUNDARY.md).
O desenho define negação por padrão, identidade por agente, mediação de
ferramentas, sandbox, aprovação humana vinculada à ação, auditoria e revogação.
Nesta etapa, o JSON é uma referência para o avaliador existente: não intercepta
nem impõe controles a agentes em execução. O gateway e a sandbox permanecem
como trabalho futuro.


### Agent Policy Evaluator v2 — fail-closed

O avaliador de políticas de agentes valida schema, allowlist, orçamento e
checkpoints humanos obrigatórios. Cada recibo inclui fingerprints SHA-256 da
requisição e da política. Ele não executa ferramentas: mesmo uma decisão
elegível apenas indica que uma futura camada executor pode avaliar a solicitação.
Ações de alto impacto continuam bloqueadas até aprovação humana em uma camada
de execução autenticada ainda não implementada.

```sh
python3 -m unittest discover -s tests -p 'test_aurion_agent_control_plane.py' -v
python3 aurion_agent_control_plane.py request.json --policy policies/agent-baseline.json --output decision.json
```


## Gateway autenticado para agentes de IA (experimental)

A camada local de admissão de agentes agora inclui autenticação Bearer por
identidade, política fail-closed, limites de requisição, rate limit, proteção
contra replay e auditoria encadeada. O gateway **não executa ferramentas**; ele
apenas autentica e decide se um pedido é elegível para um executor separado.

Documentação, preparação de credenciais e limites operacionais:
[docs/AURION-AUTHENTICATED-AGENT-GATEWAY.md](docs/AURION-AUTHENTICATED-AGENT-GATEWAY.md).

O serviço escuta em loopback por padrão. Não publique tokens, hashes de tokens ou
arquivos de auditoria no Git. Não exponha a porta diretamente à Internet.


Perfil opcional de isolamento do serviço Linux via systemd: [deploy/systemd/README.md](deploy/systemd/README.md). O perfil está versionado, mas não está instalado/ativo em nenhum computador por este commit.


## AURION Agent Behavior Watchtower

O Watchtower analisa offline a trilha de auditoria autenticada do gateway, verifica
o encadeamento SHA-256 e sinaliza negações repetidas, tentativas de ferramentas de
alto impacto, expansão de escopo e rajadas de pedidos. Não executa nem bloqueia
agentes. Gere o relatório com:

```sh
python3 aurion_agent_behavior_watch.py ./case/gateway-audit.jsonl --output ./case/agent-behavior-report.json
```

Painel local: `web/aurion-agent-behavior-watchtower.html`.
Documentação: [docs/AURION-AGENT-BEHAVIOR-WATCHTOWER.md](docs/AURION-AGENT-BEHAVIOR-WATCHTOWER.md).

## AURION Quantum-Inspired Correlator (QIC)

O QIC correlaciona eventos JSONL do AURION por ativo e janela temporal, combina classes independentes de evidência e gera um relatório explicável. A inspiração é probabilística/relacional; não utiliza hardware quântico e suas pontuações são prioridades heurísticas, não probabilidades de infecção.

```sh
python3 aurion_quantum_correlator.py aurion-events.jsonl
python3 aurion_quantum_correlator.py aurion-events.jsonl --window 600 --output qic-report.json
python3 -m unittest discover -s tests -p 'test_aurion_quantum_correlator.py' -v
```

O módulo é somente leitura. Entropia elevada é tratada como sinal fraco, pois compressão e criptografia também produzem alta entropia. O QIC não encerra processos nem bloqueia conexões. Consulte [docs/AURION-QUANTUM-INSPIRED-CORRELATOR.md](docs/AURION-QUANTUM-INSPIRED-CORRELATOR.md).


## Lions Sentinel + QIC — correlação integrada no endpoint

O Sentinel converte observações locais de novos processos e conexões TCP em eventos estruturados e executa o QIC localmente. O relatório inclui `events` e `qic_correlation`; nada é transmitido para a nuvem. Consulte [docs/LIONS-SENTINEL.md](docs/LIONS-SENTINEL.md).

```sh
python3 aurion_sentinel.py --watch-seconds 120 --interval 2 --output "$HOME/lions-sentinel-watch.json"
python3 -m unittest discover -s tests -p 'test_aurion_sentinel.py' -v
```


### Sentinel: identidade de processo

A observação local agora registra também o tempo de início do processo obtido de `/proc/<pid>/stat`, permitindo distinguir reutilização de PID durante uma janela de monitoramento.
