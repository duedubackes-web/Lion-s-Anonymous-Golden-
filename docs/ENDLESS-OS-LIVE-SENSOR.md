# Sensor local contínuo do AURION para Endless OS

## O que faz

O serviço de usuário executa `aurion_endpoint_scan.py` a cada 60 segundos e
atualiza `~/.local/share/aurion/reports/latest.json`. Inventaria metadados
de processos, memória, sistemas de arquivos e sockets TCP em LISTEN. Não captura
pacotes, não lê conteúdo de arquivos, não encerra processos e não altera rede,
kernel ou configurações. Não envia telemetria.

## Instalação no Endless OS

Depois de revisar o script `install-aurion-endpoint.sh`, execute como usuário
normal (sem sudo):

```bash
bash install-aurion-endpoint.sh
```

O instalador exige Python 3.10+, curl e systemd de usuário. Instala em
`~/.local/share/aurion`, registra um serviço systemd do usuário e inicia
automaticamente nas sessões seguintes. Não instala gateway de rede nem abre
portas externas.

## Verificação e controle

```bash
systemctl --user status aurion-endpoint-sensor.service
journalctl --user -u aurion-endpoint-sensor.service -n 30 --no-pager
cat ~/.local/share/aurion/reports/latest.json
systemctl --user stop aurion-endpoint-sensor.service
systemctl --user disable aurion-endpoint-sensor.service
```

## Limites

Este sensor produz snapshots locais periódicos, não é um EDR certificado e não
declara malware apenas por processo ou porta desconhecidos. A conexão com a
central hospedada não está ativada: o site Vercel atual é conteúdo estático e
não fornece ingestão segura de telemetria. Não envie o JSON para serviços
públicos; ele pode conter nomes de processos e caminhos de executáveis.
