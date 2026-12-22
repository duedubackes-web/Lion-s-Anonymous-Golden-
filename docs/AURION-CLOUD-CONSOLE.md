# AURION Cloud Console — arquitetura e uso

## O que é hospedado

A interface da pasta web é uma aplicação estática: pode ser aberta no navegador a partir de hospedagem gratuita. Ela não recebe telemetria, não tem API de varredura remota e não armazena seus relatórios no servidor. Os relatórios são lidos localmente pelo navegador quando você escolhe um arquivo.

## Coleta integrada no Linux

No diretório do repositório, use:

    python3 aurion_cloud_bundle.py --output aurion-security-report.json

Isso coleta inventário de processos, memória, discos, sensores térmicos e bateria Linux. Não faz varredura de conteúdo de arquivos quando não há --root.

Para também examinar uma pasta que você escolher explicitamente:

    python3 aurion_cloud_bundle.py --root "$HOME/Downloads" --max-files 500 --output aurion-security-report.json

O limite padrão é 500 arquivos por varredura para reduzir carga. Você pode repetir --root para incluir outras pastas. A coleta é somente leitura; não executa arquivos.

Para consultar um Android conectado e autorizado via ADB:

    python3 aurion_cloud_bundle.py --android --output aurion-security-report.json

Para consulta SMART em modo leitura (quando smartctl estiver instalado e o controlador permitir):

    python3 aurion_cloud_bundle.py --smart --output aurion-security-report.json

As opções --android e --smart podem ser combinadas com --root. O programa não instala ADB nem smartmontools.

## Abrir o painel

1. Abra web/aurion-cloud-console.html no site publicado ou localmente.
2. Escolha Importar relatório integrado.
3. Selecione aurion-security-report.json.
4. Confira resumo, temperatura, bateria, RAM, discos, processos, portas e achados.

O navegador processa o JSON localmente. A interface usa CSP com connect-src 'none'; importar o relatório não é uma operação de upload.

## Capacidades e limites atuais

- Linux: inventário de endpoint, hardware, bateria, SMART opcional e scanner estático de arquivos selecionados.
- Android: somente a leitura de bateria via ADB nesta coleta; para análise adicional, use o módulo Android Forensics com um relatório autorizado exportado do dispositivo.
- Windows/macOS: os coletores nativos ainda não foram implementados.
- Guardian é um monitor de polling que precisa ser iniciado localmente e observar pastas explicitamente selecionadas. Não é serviço persistente, EDR nem proteção instantânea.
- Manutenção gera um plano conservador; nenhuma exclusão ou quarentena é executada pelo bundle.
- O motor utiliza regras determinísticas e heurísticas; não é um modelo generativo treinado. Achados não comprovam malware.
- O computador executa a coleta local; o site hospeda apenas a interface. Um site estático não consegue escanear dispositivos por si só.

## Segurança

O arquivo JSON permanece no computador até que o operador o mova ou compartilhe. Revise o relatório antes de enviá-lo a terceiros, pois scanners detalhados podem incluir caminhos e nomes locais. Nenhum envio é realizado pelo AURION.
