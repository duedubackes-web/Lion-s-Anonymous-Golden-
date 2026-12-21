# AURION Maintenance & Integrity Guard

Ferramenta Linux conservadora para diagnóstico de RAM/disco, plano de limpeza
de cache antigo, quarentena recuperável e verificação de integridade SHA-256.

## Diagnóstico (somente leitura)

\`\`\`sh
python3 aurion_maintenance.py inspect
\`\`\`

Mostra espaço do diretório pessoal, RAM disponível e processos com maior RSS.
Não tenta esvaziar RAM artificialmente, não encerra processos e não altera
parâmetros do kernel.

## Planejar limpeza

\`\`\`sh
python3 aurion_maintenance.py plan --days 30 --output cleanup-plan.json
\`\`\`

O plano considera somente arquivos regulares, antigos, pertencentes ao usuário
atual e dentro de \`~/.cache\` (ou \`XDG_CACHE_HOME\`). Exclui perfis de navegador,
bibliotecas de jogos, credenciais, caches de modelos e links simbólicos.
Não inclui Downloads, documentos, fotos, jogos instalados, diretórios do sistema
ou arquivos desconhecidos fora da raiz de cache. O plano é somente leitura.

## Quarentena recuperável

Depois de revisar o JSON, a ação explícita move os candidatos para uma pasta
de quarentena, preservando a estrutura relativa:

\`\`\`sh
python3 aurion_maintenance.py apply cleanup-plan.json --confirm QUARENTENAR --output cleanup-result.json
\`\`\`

Nada é apagado permanentemente. Confira a pasta \`~/.local/share/aurion-quarantine\`
antes de decidir remover qualquer coisa manualmente. Arquivos alterados desde
a geração do plano são ignorados.

## Proteger arquivos importantes

Selecione arquivos conhecidos como íntegros e gere um manifesto:

\`\`\`sh
python3 aurion_maintenance.py protect /caminho/arquivo1 /caminho/arquivo2 --output protected-manifest.json
python3 aurion_maintenance.py verify protected-manifest.json --output integrity-report.json
\`\`\`

O manifesto registra caminho, tamanho, modo e SHA-256. A primeira coleta não
prova que o arquivo é original: a referência deve ser criada a partir de uma
fonte confiável. Guarde o manifesto em local protegido e compare novamente
após atualizações ou incidentes.

## Limites

- Não é um substituto de fsck, SMART, antivírus comercial ou EDR.
- Não desinstala jogos/aplicativos nem apaga arquivos pessoais.
- Não executa limpeza de RAM: Linux usa memória livre como cache e recupera
  recursos conforme necessário. O relatório ajuda a localizar processos que
  consomem memória.
- A quarentena precisa de espaço livre no mesmo sistema de arquivos.
- A análise de integridade compara somente os arquivos explicitamente listados.
