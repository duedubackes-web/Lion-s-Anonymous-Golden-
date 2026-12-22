# AURION Device Health

Diagnóstico local, somente leitura, da bateria e da alimentação elétrica.

## Linux

Lê /sys/class/power_supply e informa, quando o firmware disponibiliza:
- fabricante/modelo, estado de carga e temperatura;
- capacidade cheia versus capacidade de projeto (estimativa de desgaste);
- ciclos de carga;
- tensão e consumo instantâneo;
- estimativa aproximada de autonomia durante descarga;
- estado de adaptador/carregador.

Executar:
- python3 aurion_device_health.py linux
- python3 aurion_device_health.py linux --output device-health-linux.json

## Android via ADB

Com Android Platform Tools instalado e depuração USB autorizada pelo proprietário, conecte apenas um dispositivo:

- adb devices
- python3 aurion_device_health.py android --output device-health-android.json

O módulo executa apenas adb devices e adb shell dumpsys battery. Não desbloqueia bootloader, não instala APK, não lê dados de aplicativos, não altera configurações e não contorna permissões. Se ADB não estiver disponível, o proprietário pode exportar um bugreport e usar a ferramenta de triagem Android existente.

## Interpretação e limites

- Capacidade reportada abaixo de 80% gera aviso de desgaste; abaixo de 60%, sinal de desgaste elevado. São limiares orientativos, não diagnóstico de bancada.
- Temperaturas a partir de 45 °C geram aviso; a partir de 50 °C, alerta alto. Ambiente, carga e fabricante influenciam a leitura.
- A autonomia é uma divisão aproximada da energia restante pelo consumo instantâneo; pode oscilar ou não estar disponível.
- Android dumpsys battery normalmente informa nível, estado, tensão e temperatura, mas não padroniza capacidade de projeto, ciclos, saúde química nem consumo instantâneo. Não inventamos esses dados.
- O módulo não executa reparos, SMART self-test, calibração, limpeza, nem instala dependências. smartctl_available apenas informa se o utilitário existe; não significa que o disco foi testado.
- Ausência de telemetria significa desconhecido, não saudável.

## Testes

python3 -m unittest discover -s tests -p 'test_aurion_device_health.py' -v
