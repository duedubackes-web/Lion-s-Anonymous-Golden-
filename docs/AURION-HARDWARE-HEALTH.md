# AURION Hardware Health

Triagem local, somente leitura, para Linux.

## Execução

```sh
python3 aurion_hardware_health.py --output hardware-health.json
```

A coleta inclui:
- RAM total/disponível, uso estimado e swap;
- sensores térmicos expostos em /sys/class/thermal;
- ocupação do filesystem da pasta pessoal;
- inventário de discos físicos/virtuais filtrados via /sys/block, modelo, fabricante e indicação rotacional.

## SMART opcional

A consulta SMART não é executada por padrão. Se smartctl já estiver instalado, o operador pode solicitar explicitamente:

```sh
python3 aurion_hardware_health.py --smart --output hardware-smart.json
```

O módulo usa somente smartctl -a -j (leitura) para dispositivos encontrados. Não executa smartctl -t, não instala pacotes, não usa sudo automaticamente e não faz reparos. Alguns discos/controladores podem não expor os dados sem privilégios. Resultado indisponível não equivale a disco saudável.

## Limites

Temperaturas dependem dos sensores disponíveis. A ocupação da pasta pessoal não representa necessariamente todas as partições. SMART é indicador técnico, não previsão infalível de falha. Nenhum processo é encerrado e nenhum arquivo é alterado.

## Testes

```sh
python3 -m unittest discover -s tests -p 'test_aurion_hardware_health.py' -v
```
