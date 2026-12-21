# AURION Offline File Scanner

Varredura estática e somente leitura de arquivos/diretórios Linux. Não executa
arquivos, não segue links simbólicos, não apaga nem coloca arquivos em quarentena,
e não transmite dados. Não substitui um antivírus residente/EDR.

## Uso

\`\`\`sh
python3 aurion_file_scanner.py "$HOME/Downloads" --output scan-report.json
python3 aurion_file_scanner.py "$HOME" --rules ./ruleset/core --output home-scan.json
python3 aurion_file_scanner.py /caminho/arquivo --blocklist local-hashes.json --output one-file.json
\`\`\`

Relatórios são criados sem sobrescrever arquivos existentes. Por padrão, cada
arquivo tem limite de 50 MiB e cada varredura tem limite de 100.000 caminhos.
Arquivos grandes são reportados como ignorados.

## YARA

YARA é opcional. Instale \`yara-python\` somente se desejar e use regras locais
obtidas de fontes confiáveis, revisadas e versionadas. A ferramenta não baixa
regras automaticamente. Cada regra correspondente gera evidência para revisão,
não uma decisão automática.

## Blocklist local

Formato esperado:

\`\`\`json
{
  "schema": "aurion.sha256-blocklist.v1",
  "sha256": ["<64 caracteres hexadecimais>"]
}
\`\`\`

Use apenas hashes de fontes confiáveis e registre a origem/data da lista.
Uma correspondência é um indicador forte, mas a procedência da blocklist importa.

## Indicadores e limites

- SHA-256 por arquivo.
- Assinaturas simples de cabeçalho ELF, PE/DOS, ZIP, PDF e imagens.
- Dupla extensão e divergência entre extensão e assinatura.
- EICAR é identificado como arquivo de teste, não como vírus real.
- Entropia alta é apenas informativa: compressão e criptografia também elevam entropia.
- Não analisa memória de processos, bootkits, rootkits, scripts em profundidade,
  documentos complexos ou conteúdo interno de arquivos compactados.
- Heurísticas podem gerar falsos positivos; ausência de achados não garante
  que o dispositivo esteja limpo.

Nenhuma ação de contenção é executada. Qualquer quarentena futura deverá exigir
aprovação por arquivo, preservar evidência e gerar recibo de cadeia de custódia.
