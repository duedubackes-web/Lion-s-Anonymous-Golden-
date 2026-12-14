# Aurion Performance & Cleaner

## Visão geral

A camada Performance & Cleaner oferece diagnóstico local de CPU, seleção explícita de perfis de energia suportados e limpeza reversível de arquivos temporários antigos.

## 1. Diagnóstico de CPU

```bash
python3 aurion_security_scan.py cpu scan --output aurion-cpu-performance.json
```

Em Linux, o scanner combina:
- Uso da CPU, RAM, armazenamento e processos locais.
- Políticas CPUFreq: driver, governor, frequências atual/mínima/máxima e preferências de energia, quando publicadas em sysfs.
- Temperaturas expostas em `/sys/class/thermal`.
- Estado de turbo/boost quando o driver publica essa informação.
- Perfil ativo e perfis disponíveis pelo `powerprofilesctl`.
- Indicadores de alimentação externa e bateria.

Temperaturas são apresentadas com o tipo do sensor, sem assumir que todo sensor representa o processador. Drivers e firmwares podem omitir informações. Não há acesso a registradores, overclock, undervolting ou escrita em BIOS.

## 2. Perfil de energia

Consultar os perfis é feito pelo comando `cpu scan`. Para solicitar uma mudança, use explicitamente:

```bash
python3 aurion_security_scan.py cpu profile --set balanced --confirm
python3 aurion_security_scan.py cpu profile --set power-saver --confirm
python3 aurion_security_scan.py cpu profile --set performance --confirm
```

O comando:
1. Aceita apenas `balanced`, `power-saver` e `performance`.
2. Exige `--confirm`.
3. Verifica se `powerprofilesctl` e o daemon estão disponíveis.
4. Verifica se o perfil solicitado consta entre os perfis suportados.
5. Para `performance`, recusa temperaturas reportadas iguais ou acima de 85 °C e recusa bateria descarregando sem alimentação externa.
6. Confere o perfil ativo após a solicitação.

Performance não é overclock e não garante uma CPU mais rápida em toda carga. Pode aumentar energia, temperatura e ruído; certos hardwares não oferecem esse perfil. Balanced é a opção recomendada para uso cotidiano. O daemon aplica políticas suportadas pelo driver, sistema e firmware.

## 3. Pré-visualização de limpeza

A prévia é somente leitura e, por padrão, analisa os arquivos com mais de 30 dias:

```bash
python3 aurion_security_scan.py cleanup preview --older-than-days 30 --output aurion-cleanup-plan.json
```

O escopo é deliberadamente restrito ao diretório temporário devolvido por `tempfile.gettempdir()` e a seus subdiretórios. A idade mínima permitida é 7 dias. Arquivos ocultos, links simbólicos, hard links, arquivos de outros usuários e outros sistemas de arquivos são ignorados. Há limites de 10.000 entradas examinadas e 1.000 candidatos no plano.

O JSON é um plano local com caminho relativo, tamanho e metadados necessários para revalidar o arquivo. Revise-o antes de prosseguir. Feche aplicações que possam manter temporários em uso.

## 4. Quarentena reversível

Depois de revisar o plano:

```bash
python3 aurion_security_scan.py cleanup quarantine --plan aurion-cleanup-plan.json --confirm
```

A aplicação exige confirmação e revalida cada item: arquivo regular, proprietário, tamanho, inode, dispositivo e timestamps. Um arquivo alterado desde a prévia é recusado. Os itens aceitos são movidos para `~/.local/share/aurion/quarantine/<id>/`, mantendo o caminho relativo e um manifesto.

A quarentena e o diretório temporário devem estar no mesmo sistema de arquivos para que a movimentação seja atômica. Caso o local padrão esteja em outro volume, informe `--quarantine-dir` apontando para uma pasta no mesmo volume; o sistema recusa a operação se não conseguir confirmar essa condição.

O comando retorna um identificador de 32 caracteres. Guarde-o.

## 5. Restauração

```bash
python3 aurion_security_scan.py cleanup restore --quarantine-id IDENTIFICADOR --confirm
```

A restauração não sobrescreve arquivos que tenham sido criados no caminho original depois da quarentena. Os itens que encontram conflito permanecem na quarentena para revisão manual. Se o volume original não estiver disponível ou a pasta temporária tiver sido removida por uma limpeza externa/reinicialização, a operação não deve ser forçada.

**O módulo não possui exclusão permanente.** A remoção definitiva de uma quarentena, quando desejada, precisa ser uma decisão separada do titular do computador, depois de verificar que os aplicativos continuam funcionando e que nenhum dado necessário foi isolado.

## 6. O que o Cleaner não faz

- Não limpa RAM à força, não mata processos e não desativa serviços.
- Não percorre Downloads, Documentos, imagens, projetos, caches de navegador ou dados de aplicativos.
- Não apaga diretórios inteiros nem arquivos ocultos.
- Não altera permissões, ownership, sysfs, governor diretamente ou parâmetros de inicialização.
- Não promete aumento percentual de desempenho.
- Não apaga nada permanentemente.

## 7. Referências

- Linux CPUFreq: https://www.kernel.org/doc/html/latest/admin-guide/pm/cpufreq.html
- powerprofilesctl: https://manpages.debian.org/unstable/power-profiles-daemon/powerprofilesctl.1.en.html
- BleachBit — fluxo de pré-visualização e revisão: https://docs.bleachbit.org/doc/general-usage/
- BleachBit — considerações sobre cache e desempenho: https://docs.bleachbit.org/doc/frequently-asked-questions/

O Aurion não incorpora o código do BleachBit. A referência é usada para justificar pré-visualização e revisão antes de uma limpeza; o mecanismo Aurion aplica um escopo menor e usa quarentena restaurável.
