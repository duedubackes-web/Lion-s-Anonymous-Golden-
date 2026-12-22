# AURION Cloud Console — arquitetura e uso

## O que é hospedado

A interface da pasta web é uma aplicação estática: pode ser aberta no navegador a partir de hospedagem gratuita. Ela não recebe telemetria, não tem API de varredura remota e não armazena seus relatórios no servidor. Os relatórios são lidos localmente pelo navegador quando você escolhe um arquivo.

## Coleta integrada no Linux

### Iniciador guiado

No Endless OS e em outras distribuições Linux com Bash e Python 3.10+, execute na pasta do projeto:

    bash aurion-start.sh

O iniciador usa janelas do Zenity quando disponíveis e, caso contrário, faz perguntas no terminal. Ele grava relatórios em Documents/AURION-Reports, oferece a escolha explícita de uma pasta para examinar e pode incluir Android ADB e SMART se as ferramentas já estiverem disponíveis. Ao terminar, abre a central hospedada e a pasta do relatório.

O iniciador não usa sudo, não instala pacotes, não registra serviços de inicialização, não ativa monitoramento persistente e não envia dados. Sem escolher uma pasta, nenhuma varredura de conteúdo de arquivos é feita. O limite do modo guiado é de 500 arquivos, com um único worker.

### Modo manual

No diretório do repositório, use:

    python3 aurion_cloud_bundle.py --output aurion-security-report.json

Isso coleta inventário de processos, memória, discos, sensores térmicos e bateria Linux. O relatório também identifica distribuição, versão do sistema, kernel, arquitetura, modelo de CPU, núcleos lógicos, carga média e tempo de atividade. Não registra o hostname nem número de série. Não faz varredura de conteúdo de arquivos quando não há --root.

Para também examinar uma pasta que você escolher explicitamente:

    python3 aurion_cloud_bundle.py --root "$HOME/Downloads" --max-files 500 --output aurion-security-report.json

O limite padrão é 500 arquivos por varredura para reduzir carga. Você pode repetir --root para incluir outras pastas. A coleta é somente leitura; não executa arquivos.

Para consultar um Android conectado e autorizado via ADB:

    python3 aurion_cloud_bundle.py --android --output aurion-security-report.json

Para consulta SMART em modo leitura (quando smartctl estiver instalado e o controlador permitir):

    python3 aurion_cloud_bundle.py --smart --output aurion-security-report.json

As opções --android e --smart podem ser combinadas com --root. O programa não instala ADB nem smartmontools.

A triagem Android consulta a bateria por dumpsys e filtra uma lista pequena de propriedades do sistema: fabricante/modelo, versão do Android, nível de patch, Verified Boot, estado de bloqueio do bootloader, criptografia e modo SELinux. Propriedades fora dessa lista são descartadas. O número de série não é salvo. A triagem não lista aplicativos, não lê arquivos pessoais e não altera configurações.

## Abrir o painel

1. Abra web/aurion-cloud-console.html no site publicado ou localmente.
2. Escolha Importar relatório integrado.
3. Selecione aurion-security-report.json.
4. Confira resumo, distribuição/kernel/CPU, temperatura, bateria, RAM, discos, SMART, processos, portas e sinais básicos de segurança Android.

O navegador processa o JSON localmente. A interface usa CSP com connect-src 'none'; importar o relatório não é uma operação de upload.

## Capacidades e limites atuais

- Linux: inventário de endpoint, hardware, bateria, SMART opcional e scanner estático de arquivos selecionados.
- Android: leitura de bateria e triagem limitada de propriedades de segurança via ADB autorizado. Não é antivírus Android e não analisa APKs nem dados de aplicativos.
- Windows/macOS: os coletores nativos ainda não foram implementados. O coletor integrado recusa esses sistemas em vez de produzir um relatório Linux incorreto.
- Guardian é um monitor de polling que precisa ser iniciado localmente e observar pastas explicitamente selecionadas. Não é serviço persistente, EDR nem proteção instantânea.
- Manutenção gera um plano conservador; nenhuma exclusão ou quarentena é executada pelo bundle.
- O motor utiliza regras determinísticas e heurísticas; não é um modelo generativo treinado. Achados não comprovam malware.
- O computador executa a coleta local; o site hospeda apenas a interface. Um site estático não consegue escanear dispositivos por si só.

## Segurança

O arquivo JSON permanece no computador até que o operador o mova ou compartilhe. Revise o relatório antes de enviá-lo a terceiros, pois scanners detalhados podem incluir caminhos e nomes locais. Nenhum envio é realizado pelo AURION.
