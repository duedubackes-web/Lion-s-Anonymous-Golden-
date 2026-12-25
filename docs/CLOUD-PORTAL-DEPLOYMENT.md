# Lions Anonymous — portal web na nuvem

## Publicação atual

- Projeto Vercel: `lions-anonymous`
- URL pública: https://lions-anonymous.vercel.app
- Plataforma: plano Hobby existente, hospedagem estática.
- Origem do conteúdo: `web/index.html` da branch `feature/network-telemetry-v1`.
- Banco de dados: nenhum.
- Funções de servidor: nenhuma.
- Segredos/API keys no navegador: nenhum.

## O que o portal faz

O portal é uma central visual de investigação. Ele importa relatórios JSON/JSONL selecionados pelo usuário, processa-os no navegador, apresenta indicadores e permite exportar um resumo. O arquivo selecionado não é enviado automaticamente a um servidor. A demonstração usa dados fictícios.

## O que ainda não faz

A publicação web não instala sensores no Linux/Android, não mantém conexões persistentes com endpoints, não monitora processos em tempo real, não executa varredura remota e não contém backend de autenticação ou banco de dados. A indicação "sem sensor conectado" é intencional e honesta.

## Operação sem cobrança

A publicação foi feita como conteúdo estático no plano Hobby já disponível. Não foram provisionados banco de dados, storage pago, funções serverless, IA paga ou serviços externos. Respeitar os limites gratuitos da plataforma; não fazer upgrade automático.

## Atualizações futuras

A primeira publicação foi feita diretamente por arquivos para evitar depender de uma integração GitHub ainda não instalada na conta Vercel. Portanto, novos commits no GitHub não são publicados automaticamente ainda. Para CI/CD contínuo, o proprietário deve conectar a integração GitHub na Vercel; depois disso, configurar o diretório raiz como `web` e a branch de produção aprovada.

## Segurança

- Manter CSP restritiva e sem scripts externos.
- Nunca incluir tokens ou credenciais no HTML/JavaScript público.
- Não enviar relatórios, caminhos pessoais, nomes de processos ou dados de rede sem consentimento explícito.
- Qualquer agente de endpoint futuro deve usar identidade por dispositivo, TLS, autenticação rotativa, limites de taxa, validação de esquema e revogação.
- Modo Monitor/recomendação como padrão; contenção somente com política explícita, recibo de integridade e aprovação humana.
