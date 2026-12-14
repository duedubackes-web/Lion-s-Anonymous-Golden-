# Regras YARA do Aurion

Este diretório aceita regras locais `.yar` e `.yara` para a integração YARA-X.

## Regra incluída

- `aurion-lab.yar`: regra sintética que reconhece somente o marcador de teste `AURION_LAB_SYNTHETIC_MARKER_2026`. Não é uma assinatura de malware nem protege contra uma família real de ameaças.

## Procedimento para novas regras

1. Registrar repositório upstream, autor, versão/commit, data de coleta e licença.
2. Preservar metadados e atribuição exigida pelo autor.
3. Revisar a regra antes de executar; não aceitar regras arbitrárias de fontes desconhecidas.
4. Testar com amostras benignas sintéticas e casos positivos controlados.
5. Medir falsos positivos, custo de CPU e tempo de execução.
6. Só então aprovar o arquivo para uso no conjunto de regras de produção.

O scanner rejeita diretórios sem regras, limita o conjunto a 200 arquivos e 10 MiB e limita a varredura a 2.000 arquivos regulares. A execução é local e não modifica as evidências.
