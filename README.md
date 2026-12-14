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



## Aurion Cyber Defense — scanner de computador, Android e antivírus

O scanner local foi unificado em `aurion_security_scan.py`:

```bash
python3 aurion_security_scan.py host --output aurion-host-report.json
python3 aurion_security_scan.py engines --output aurion-engines.json
python3 aurion_security_scan.py yara-x --rules ./rules/yara --path ./pasta-autorizada --output aurion-yara-report.json
adb devices -l
python3 aurion_security_scan.py android --serial IDENTIFICADOR_ADB --output aurion-android-report.json
python3 aurion_security_scan.py clamav --path ./pasta-autorizada --output aurion-antivirus-report.json
```

O modo host mede carga de CPU, memória, armazenamento e processos locais. O modo Android exige autorização ADB no próprio aparelho e consulta somente modelo, versão, bateria, volume `/data` e contagem de pacotes de terceiros. O modo YARA-X usa regras locais revisadas, com limites de CPU/tempo/arquivos. O modo ClamAV varre somente o caminho informado e não remove nem coloca arquivos em quarentena. Nenhuma função faz limpeza automática.

A regra `rules/yara/aurion-lab.yar` é uma fixture sintética e serve apenas para validar o pipeline; ela não detecta ameaças reais. Instale o binário `yr` a partir dos [releases oficiais do YARA-X](https://github.com/VirusTotal/yara-x/releases) para executar o adaptador. Abra `web/aurion-defesa.html` para o guia de utilização. Para entender a seleção de projetos, licenças, atribuição de regras e limitações, consulte `docs/ANTIVIRUS-ECOSYSTEM.md`. Motores não são instalados nem atualizados automaticamente; a ausência de alerta não comprova que o sistema está livre de ameaças.


## Aurion Performance & Cleaner — CPU e limpeza reversível

Diagnóstico do processador, frequência/governor, temperaturas expostas pelo Linux e perfis de energia suportados:

```bash
python3 aurion_security_scan.py cpu scan --output aurion-cpu-performance.json
python3 aurion_security_scan.py cpu profile --set balanced --confirm
# performance: somente quando suportado, com alimentação e temperatura adequadas
python3 aurion_security_scan.py cpu profile --set performance --confirm
```

O módulo não faz overclock, não altera tensão/BIOS e não desativa proteções térmicas. O perfil `performance` só é aplicado se estiver disponível e se as verificações térmicas/energia permitirem.

Limpeza de temporários em duas etapas:

```bash
python3 aurion_security_scan.py cleanup preview --older-than-days 30 --output aurion-cleanup-plan.json
# Revise o JSON antes de autorizar qualquer movimento
python3 aurion_security_scan.py cleanup quarantine --plan aurion-cleanup-plan.json --confirm
# Use o ID retornado para restaurar
python3 aurion_security_scan.py cleanup restore --quarantine-id IDENTIFICADOR --confirm
```

A limpeza é restrita à árvore temporária do usuário. Arquivos ocultos, links, hard links, arquivos de outros usuários e outros sistemas de arquivos são ignorados. O plano é revalidado antes da movimentação; nada é apagado permanentemente. A quarentena padrão fica em `~/.local/share/aurion/quarantine` e precisa estar no mesmo sistema de arquivos dos temporários.

Abra `web/aurion-performance.html` para copiar os comandos. Consulte `docs/AURION-PERFORMANCE-CLEANER.md` para regras e limitações.

## Linha do tempo e grafo forense

Abra `web/aurion-forensics.html` no Command Center para importar um conjunto JSON local, normalizar eventos em UTC, visualizar relações de coocorrência e listar candidatos a âncora entre artefatos distintos. A análise acontece no navegador e não transmite os arquivos. Consulte `docs/AURION-CORRELATION.md` para o contrato dos dados e as limitações: `mtime < ctime` é apenas um indício, referências a espaço livre dependem de metadados fornecidos por um parser, e correlação não identifica pessoas.

Os módulos Python `detection/anti_forensics.py`, `correlation/timeline.py` e `correlation/entity_graph.py` possuem testes sintéticos executados pelo workflow em Python 3.11, 3.12 e 3.13.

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


## Aurion Device Health — SMART e bateria

Execute o diagnóstico local e somente leitura:

~~~bash
python3 aurion_security_scan.py device-health --output aurion-device-health.json
~~~

Quando smartctl estiver instalado e o controlador expuser os dados, o módulo consulta o estado SMART, indicadores NVMe e atributos ATA selecionados, com limite de oito dispositivos. Também lê saúde, ciclos e capacidade atual/de projeto da bateria quando publicados pelo Linux. Não usa sudo, não instala pacotes, não executa autotestes, não repara discos e não apaga arquivos. Número de série e identificadores semelhantes são omitidos.

Ausência de smartctl ou de dados SMART não significa que o disco esteja saudável. Alertas críticos justificam backup imediato e avaliação técnica. Leia docs/AURION-DEVICE-HEALTH.md e abra web/aurion-device-health.html no Command Center.
