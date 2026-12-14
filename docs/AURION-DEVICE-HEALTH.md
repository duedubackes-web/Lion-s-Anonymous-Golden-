# Aurion Device Health — SMART e bateria

## Objetivo

O módulo reúne indicadores de saúde do armazenamento e da bateria publicados localmente pelo Linux. Ele é complementar ao diagnóstico de CPU, memória e espaço livre.

## Execução

~~~bash
python3 aurion_security_scan.py device-health --output aurion-device-health.json
~~~

O relatório JSON é salvo no computador. A execução é somente leitura.

## Armazenamento SMART

Quando smartctl está instalado, o AURION:
1. Lista os dispositivos compatíveis com smartctl --scan -j.
2. Limita a consulta a oito dispositivos.
3. Consulta somente resumo de saúde e atributos com smartctl -j -H -A.
4. Interpreta, quando publicados, o resultado geral SMART, alertas críticos NVMe, erros de mídia, reserva disponível, estimativa de desgaste NVMe e atributos ATA conhecidos de setores realocados/pendentes/não corrigíveis.
5. Omite número de série e outros identificadores de hardware do relatório.

A consulta pode falhar por falta de permissão, suporte do controlador ou adaptador USB/RAID. O AURION não solicita senha, não usa sudo, não instala smartmontools, não executa autotestes longos e não escreve, repara, formata ou altera partições.

Um sinal SMART de atenção ou crítico é motivo para proteger os dados e procurar avaliação técnica; não é um diagnóstico definitivo. Um resultado sem alertas não garante que o disco não falhará. Mantenha backup independente.

Para habilitar a consulta, instale smartmontools apenas por um canal oficial e confiável da sua distribuição. O scanner não instala dependências automaticamente.

## Bateria

No Linux, o módulo lê os atributos publicados pelo kernel em /sys/class/power_supply, como:
- estado/status e health;
- nível de carga;
- ciclos, quando informados;
- capacidade atual e de projeto (energy_full/energy_full_design, ou charge_full/charge_full_design).

A estimativa percentual compara capacidade atual e de projeto somente quando os dois valores existem e são válidos. Nem todo equipamento expõe esses atributos; valor ausente é apresentado como indisponível, não como defeito.

## Privacidade e limites

- Não lê documentos, fotos, arquivos do usuário nem conteúdo de setores.
- Não coleta números de série, UUIDs, senhas ou identificadores de conta.
- Não envia dados para serviços externos.
- Não altera o perfil de energia, não executa reparos e não apaga arquivos.
- O suporte deste módulo usa interfaces Linux; outras plataformas recebem aviso de suporte limitado.

## Testes

A suíte cria arquivos sysfs sintéticos e simula as respostas JSON do smartctl. Isso valida os parsers e limites sem consultar discos reais. A leitura real depende do hardware, driver, versão do smartmontools e permissões do usuário.
