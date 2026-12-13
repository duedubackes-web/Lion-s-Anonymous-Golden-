# Aurion Scanner & Optimizer

## Estado atual: scanner local v0.1.0 (somente leitura)

O `aurion_scanner.py` cria um relatório JSON do computador onde é executado. Usa bibliotecas padrão do Python e não exige serviço pago.

```bash
python3 aurion_scanner.py
python3 aurion_scanner.py --output meu-diagnostico.json
python3 -m unittest discover -s tests -v
```

### O que ele coleta
- Sistema operacional, versão, arquitetura e nome do equipamento.
- Memória RAM (Linux via `/proc/meminfo`; outros sistemas tentam usar `psutil`, se instalado).
- Capacidade, uso e espaço livre no volume do diretório pessoal.
- Diretórios temporários/cache conhecidos e estimativa de arquivos com mais de sete dias, com limite de 20 mil arquivos por área.
- Estado consultável do Microsoft Defender no Windows; presença do ClamAV no Linux; orientação para XProtect no macOS.
- Testes simples de conexão TCP com dois destinos públicos. Isso é diagnóstico de conectividade, não teste de velocidade.
- Presença do ADB e lista de dispositivos Android autorizados, se o Android Platform Tools estiver instalado.

### Limites e segurança
- O scanner é somente leitura. Não exclui cache, arquivos temporários, logs, aplicativos ou dados.
- Arquivos antigos são apenas candidatos; idade não significa que sejam lixo.
- Não promete detectar todos os vírus. Use o antivírus atualizado do sistema e um scanner confiável para varredura completa.
- Não encerra processos, não limpa RAM à força e não altera configurações de rede. Sistemas operacionais gerenciam memória automaticamente; liberar RAM indiscriminadamente pode piorar o desempenho.
- Não limpa servidor pela internet. Para isso será necessário um agente separado, instalado em servidor próprio, com autenticação forte, escopo explícito, trilha de auditoria, modo simulação e confirmação antes de alterações.
- No Android, o ADB só mostra aparelhos que o proprietário conectou e autorizou. Cache e dados de aplicativos devem ser gerenciados nas configurações do próprio aparelho; dados de apps podem incluir sessões, mensagens e arquivos importantes.

## Próximas etapas planejadas
1. Agente Windows/macOS/Linux com inventário, verificação de integridade e integração opcional com antivírus nativo.
2. Aplicativo Android complementar com permissões transparentes e análise de armazenamento, bateria e apps instalados.
3. Painel de rede com DNS, latência, perda de pacotes e diagnóstico Wi-Fi; sem prometer aumentar a velocidade do provedor.
4. Agente para servidores próprios com autenticação por chave, inventário, análise de logs e limpeza assistida de diretórios explicitamente configurados.
5. Quarentena e limpeza somente após revisão, backup, simulação e confirmação explícita.
6. Relatórios de ameaças com evidências, hash, data, fonte e nível de confiança.

Nenhuma dessas etapas futuras deve ser apresentada como implementada até haver código, testes e validação correspondentes.
