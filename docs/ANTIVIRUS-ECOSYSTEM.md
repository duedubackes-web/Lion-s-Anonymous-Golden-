# Aurion — Ecossistema de proteção e antivírus

## Objetivo

Construir uma plataforma local-first de proteção e triagem para computadores e dispositivos Android próprios ou autorizados. O Aurion integra motores especializados por adaptadores, preserva a proveniência e apresenta resultados revisáveis. Não existe um único motor capaz de provar que um sistema está livre de malware.

## Mapa de projetos open source (14 de dezembro de 2026)

| Projeto | Papel | Licença consultada | Política de integração |
|---|---|---|---|
| [ClamAV](https://github.com/Cisco-Talos/clamav) | Motor de antivírus por assinaturas e análise de arquivos | GPL-2.0 | Adaptador local por executável; respeitar obrigações GPL ao distribuir componentes derivados/embutidos. |
| [YARA-X](https://github.com/VirusTotal/yara-x) | Correspondência de padrões binários/textuais e classificação | BSD-3-Clause | Preferir para novas regras YARA; motor externo opcional. |
| [YARA](https://github.com/VirusTotal/yara) | Compatibilidade com regras e ferramentas existentes | Verificar licença da versão usada | Projeto em modo de manutenção; manter somente como compatibilidade. |
| [SigmaHQ](https://github.com/SigmaHQ/sigma) | Regras genéricas para detecção e threat hunting em logs | DRL 1.1 para regras | Importar com autoria, link, licença e metadados de cada regra; Sigma não é antivírus de arquivos. |
| [MVT](https://github.com/mvt-project/mvt) | Perícia consensual Android/iOS e indicadores de comprometimento | MVT License 1.1 | Uso somente com consentimento explícito do titular dos dados; analisar termos antes de redistribuir. |
| [Wazuh](https://github.com/wazuh/wazuh) | Plataforma de monitoramento, detecção e resposta em endpoints | Licenciamento misto por diretório/componente | Avaliar como integração externa; o motor inclui AGPL-3.0-or-later e bibliotecas com licenças duplas. |
| [osquery](https://github.com/osquery/osquery) | Inventário e telemetria do sistema via SQL | Apache-2.0 OR GPL-2.0-only | Adaptador de consultas somente leitura; validar consultas e minimização de dados. |

A documentação do ClamAV esclarece que ele é um toolkit antivírus, mas não uma suíte tradicional completa de proteção de endpoint. MVT se apresenta como ferramenta de perícia para técnicos e investigadores, não como autoavaliação simples para consumidor final. Essas distinções definem o papel correto de cada integração.

## Componentes já preparados no Aurion

- `scanners/host_health.py`: mede uso de CPU, memória, armazenamento e processos locais; não encerra processos.
- `scanners/android.py`: consulta modelo, versão Android, bateria, volume /data e quantidade de pacotes de terceiros via ADB autorizado.
- `detection/antivirus.py`: inventaria executáveis locais e oferece varreduras explícitas não destrutivas via ClamAV e YARA-X.
- `aurion_security_scan.py`: CLI unificada para diagnóstico do host, Android, inventário de motores e varreduras ClamAV/YARA-X.
- `tests/test_host_android_scanners.py` e `tests/test_antivirus.py`: contratos com dados sintéticos e comandos simulados.

## Executar

Diagnóstico do computador:

```bash
python3 aurion_security_scan.py host --output aurion-host-report.json
```

Inventário de motores instalados:

```bash
python3 aurion_security_scan.py engines --output aurion-engines.json
```

Android próprio/autorizado (aceite a chave RSA na tela do aparelho):

```bash
adb devices -l
python3 aurion_security_scan.py android --serial IDENTIFICADOR_ADB --output aurion-android-report.json
```

Varredura YARA-X com regras locais revisadas:

```bash
python3 aurion_security_scan.py yara-x --rules ./rules/yara --path ./pasta-autorizada --output aurion-yara-report.json
```

O adaptador exige o executável `yr`, limita CPU, threads, tempo, tamanho do conjunto de regras e quantidade de arquivos. O repositório contém uma regra sintética de laboratório, não uma assinatura de ameaça real.

Varredura ClamAV de um caminho que você possui ou está autorizado a analisar:

```bash
python3 aurion_security_scan.py clamav --path ./pasta-para-analisar --output aurion-antivirus-report.json
```

O adaptador ClamAV percorre diretórios recursivamente, limita a seleção a 2.000 arquivos regulares e não remove, não move e não coloca arquivos em quarentena. O resultado retorna as detecções e limitações conhecidas. Instalação e atualização de motores/assinaturas ficam sob controle do usuário e do gerenciador de pacotes do sistema.

## Limpeza assistida — não destrutiva

CPU não é "limpa" por software. O Aurion aponta carga elevada e processos que merecem revisão; o usuário decide quais aplicativos reconhecidos pode fechar. Para armazenamento, o relatório sinaliza uso alto e recomenda revisão manual de downloads, mídia e caches.

No Android, o Aurion não chama `pm clear`, não desinstala pacotes e não usa comandos de limpeza. Para liberar espaço, o titular pode revisar Configurações → Armazenamento e Configurações → Apps → [aplicativo] → Armazenamento → Limpar cache. "Limpar dados" pode apagar sessões, mensagens, arquivos e configurações; não deve ser automatizado.

## Governança de regras e assinaturas

1. Registrar upstream, URL, commit/tag, data de sincronização, licença, autoria e hash de cada conjunto de regras.
2. Não copiar repositórios inteiros nem redistribuir regras sem confirmar licença, atribuição e obrigações.
3. Preferir regras pequenas, revisadas, com metadados, referência e justificativa.
4. Testar cada regra com amostras benignas sintéticas e casos positivos controlados; acompanhar falsos positivos.
5. Nunca executar amostras suspeitas no computador do investigador. Qualquer análise dinâmica exige sandbox isolada, sem credenciais e sem acesso à rede corporativa.
6. Não enviar arquivos, hashes privados, nomes de usuário ou evidências para serviços externos sem consentimento explícito.
7. Manter SBOM, avisos de terceiros, política de atualização, assinatura dos artefatos e processo de resposta a vulnerabilidades.

## Licenças: condição antes de comercialização

"Open source" não significa que todo código possa ser combinado e vendido sob qualquer licença. ClamAV é GPL-2.0; YARA-X é BSD-3-Clause; as regras Sigma usam DRL 1.1 com obrigações de atribuição; MVT License 1.1 contém uma condição de uso consensual; Wazuh usa licenças diferentes por componente. Antes de embutir, modificar ou distribuir qualquer projeto, fazer análise jurídica da licença e das dependências exatas da versão escolhida. Esta tabela é inventário técnico inicial, não parecer jurídico.

## Referências primárias

- ClamAV: https://docs.clamav.net/Introduction.html
- YARA-X: https://github.com/VirusTotal/yara-x
- YARA legacy: https://github.com/VirusTotal/yara
- Sigma e licença das regras: https://github.com/SigmaHQ/sigma e https://github.com/SigmaHQ/Detection-Rule-License
- MVT: https://docs.mvt.re/en/latest/introduction/ e https://license.mvt.re/1.1/
- Wazuh: https://github.com/wazuh/wazuh
- osquery: https://github.com/osquery/osquery
- ADB: https://developer.android.com/tools/adb


## Performance & Cleaner — contratos técnicos

### Diagnóstico e perfil de CPU

`scanners/cpu_optimizer.py` lê, sem escrita, as políticas CPUFreq disponíveis em `/sys/devices/system/cpu/cpufreq/policy*`, temperaturas expostas em `/sys/class/thermal/thermal_zone*`, turbo/boost quando publicado pelo driver e perfis de energia do `powerprofilesctl`.

O comando `cpu profile` só aceita `balanced`, `power-saver` e `performance`, exige `--confirm`, verifica se o perfil está disponível e confirma o estado após a alteração. Performance é recusado quando a temperatura reportada atinge 85 °C ou mais, ou quando o sistema informa bateria descarregando sem alimentação externa. Mesmo permitido, o perfil pode elevar consumo, calor e ruído. Não há overclock, undervolting, mudança direta de sysfs, escrita em BIOS ou desativação de proteções.

### Limpeza reversível

`maintenance/cleanup.py` implementa prévia, plano JSON, quarentena e restauração. Por segurança, somente aceita diretórios dentro do `tempfile.gettempdir()` do usuário atual. Idade mínima de 7 dias; padrão de 30 dias. Arquivos ocultos, links simbólicos, hard links, arquivos de outros proprietários e outros sistemas de arquivos são ignorados. A varredura limita o trabalho a 10.000 entradas e o plano a 1.000 arquivos.

A aplicação exige um plano prévio e `--confirm`. Antes de mover, o módulo revalida tipo, proprietário, tamanho, inode, dispositivo e timestamps; arquivo alterado desde a prévia é rejeitado. A movimentação usa quarentena no mesmo sistema de arquivos, com manifesto atualizado a cada item. A restauração nunca sobrescreve um arquivo novo no caminho original. Não existe exclusão permanente no módulo.

A pasta padrão é `~/.local/share/aurion/quarantine`. Se ela estiver em outro sistema de arquivos, a operação falha de forma segura; pode-se informar `--quarantine-dir` para escolher outro local no mesmo volume. Feche aplicações que possam usar arquivos temporários antes da aplicação. A idade e os metadados não provam que um arquivo esteja sem uso.

### Referências de projeto

- Linux CPUFreq: https://www.kernel.org/doc/html/latest/admin-guide/pm/cpufreq.html
- power-profiles-daemon / powerprofilesctl: https://manpages.debian.org/unstable/power-profiles-daemon/powerprofilesctl.1.en.html
- BleachBit — pré-visualização antes de limpeza: https://docs.bleachbit.org/doc/general-usage/
- BleachBit — cache pode acelerar acessos subsequentes: https://docs.bleachbit.org/doc/frequently-asked-questions/

O Aurion não copia o código do BleachBit; adota apenas o padrão operacional de pré-visualização/revisão antes de qualquer ação. A limpeza é deliberadamente mais restrita e reversível.

## Não implementado ainda

- Proteção em tempo real e bloqueio de execução.
- Atualização automática autenticada de assinaturas.
- Quarentena com rollback, ACLs e cadeia de custódia.
- Integração de YARA-X com gestão e teste automatizado de regras.
- MVT em fluxo de aquisição Android consentida.
- Agente multiplataforma instalado e monitoramento centralizado.
- Assinatura de relatórios e verificação independente de integridade.

Esses itens só devem ser anunciados depois de implementação, testes, revisão de licença e validação de segurança.
