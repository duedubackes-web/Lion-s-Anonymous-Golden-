# AURION AI Guardian

Auditoria estática local de configurações JSON de agentes de IA e servidores MCP.
Procura indicadores de credenciais embutidas, escopo amplo de arquivos, saída
de rede irrestrita, dependências sem versão fixada, ferramentas de execução e
ações de escrita/exclusão/publicação.

## Uso

\`\`\`sh
python3 aurion_ai_guardian.py caminho/agent-config.json --output caso/ai-agent-audit.json
python3 -m unittest discover -s tests -p 'test_aurion_ai_guardian.py' -v
\`\`\`

O relatório registra somente localização, regra, severidade e recomendação.
Valores semelhantes a segredos são omitidos. O scanner não conecta a agentes,
não invoca ferramentas, não executa comandos, não muda permissões e não envia
dados pela rede.

## Limites

É auditoria heurística de configuração, não monitoramento de runtime nem
detecção universal de prompt injection. Arquivos YAML/TOML ainda não são
interpretados. A ausência de alertas não certifica segurança. Revise os achados
e valide as permissões efetivas no sistema que executa o agente.
