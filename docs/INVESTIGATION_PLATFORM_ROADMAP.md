# LION'S ANONYMOUS GOLDEN — Plano de evolução

## Objetivo
Evoluir o projeto de triagem local para uma plataforma modular de inteligência cibernética e perícia digital, com foco em investigações autorizadas, evidências verificáveis, reprodutibilidade e proteção de dados.

## Princípios obrigatórios
- Trabalhar somente em ativos, contas, dispositivos e conjuntos de dados próprios ou com autorização documentada.
- Não coletar credenciais, quebrar senhas, invadir contas, contornar autenticação, instalar persistência ou acessar dados privados sem consentimento.
- Priorizar fontes públicas, passivas e APIs oficiais; respeitar termos de uso, limites e legislação aplicável.
- Registrar origem, horário UTC, operador, escopo, método, versão da ferramenta e SHA-256 de cada evidência.
- Separar fatos observados, inferências e hipóteses; não apresentar correlação como prova de identidade.

## Módulos planejados

### 1. Aurion Evidence Core
- Registro de caso, objetivo, autorização, escopo e responsáveis.
- Ingestão de arquivos e logs com cálculo SHA-256.
- Manifesto de proveniência, trilha de auditoria append-only e exportação JSON/CSV.
- Linha do tempo unificada com origem e confiança de cada evento.

### 2. Network & IP Intelligence
- Análise de logs de firewall, DNS, proxy e servidores fornecidos pelo investigador.
- Enriquecimento de IP público por RDAP/WHOIS, ASN, DNS reverso e reputação via fontes públicas ou APIs configuradas.
- Normalização de timestamps e correlação temporal.
- Não realizar varredura intrusiva, exploração ou atribuição de pessoa a partir de um IP isolado.

### 3. Email & Domain Forensics
- Análise de cabeçalhos de e-mail fornecidos legitimamente: Received, SPF, DKIM, DMARC e alinhamento de domínio.
- DNS passivo e registros públicos de domínio.
- Detecção de spoofing e inconsistências; não tentar entrar em caixas postais nem obter senhas.

### 4. File & Malware Triage
- Identificação por assinatura, hash, metadados e indicadores estáticos.
- YARA opcional com regras revisadas; integração com serviços de reputação apenas mediante envio consciente e autorizado.
- Nunca executar amostras no host do investigador; análise dinâmica somente em sandbox isolada e controlada.

### 5. OSINT Workspace
- Coleta manual/assistida de fontes abertas, URLs, datas, capturas e notas.
- Deduplicação, classificação de confiabilidade e preservação de contexto.
- Sem doxxing, perseguição, bypass de privacidade ou coleta de dados sensíveis desnecessários.

### 6. Endpoint & Log Forensics
- Importação de logs de Linux/Windows, SELinux/AVC e inventários autorizados.
- Normalização de eventos, regras transparentes e explicação do motivo de cada alerta.
- Preservar os analisados originais; gerar cópias de trabalho e hashes.

### 7. AI Investigation Copilot
- Resumir evidências e sugerir próximos passos não intrusivos.
- Responder com citações internas para cada achado.
- Mostrar nível de confiança, lacunas e explicações alternativas.
- Nunca inventar evidências nem tomar ações externas automaticamente.

## Arquitetura proposta
- Núcleo local-first em Python, mantendo compatibilidade com a CLI atual.
- Interface web estática modular em `web/`; API local opcional para tarefas pesadas.
- Adaptadores independentes para fontes externas, todos desativados por padrão e configurados por chave do usuário.
- Esquema de evento comum: `case_id`, `event_id`, `timestamp_utc`, `source`, `asset`, `event_type`, `summary`, `evidence_hash`, `confidence`, `limitations`.
- Exportações compatíveis com a Central de Evidências/Aurion já existente.

## Etapas de implementação
1. Consolidar modelo de caso, proveniência e trilha de auditoria.
2. Unificar importadores atuais (SELinux, arquivos, inventário, fontes) sob o esquema comum.
3. Criar analisador de cabeçalho de e-mail offline com amostras sintéticas.
4. Criar analisador de logs de rede e enriquecimento passivo com cache e limites.
5. Adicionar painel de correlação temporal e relatório de caso.
6. Introduzir assistente de IA somente após os dados e citações estarem estruturados.

## Critérios de qualidade
- Testes unitários para entradas válidas, inválidas, limites e falhas parciais.
- Fixtures sintéticas; nenhum dado pessoal real nos testes.
- Reprodutibilidade: mesma entrada e versão produzem o mesmo relatório, salvo campos de execução documentados.
- Documentar limites, falsos positivos e fonte de cada indicador.
- Nenhuma integração deve gerar cobrança ou transmitir arquivos sem consentimento explícito.

## Estado conhecido do projeto
O repositório já contém triagem SELinux/AVC, processamento em lote com manifesto SHA-256, exportação Aurion, central de evidências, investigação local de arquivos, inventário de serviços, mesa de fontes e revisão de runtimes Java. Esta evolução deve preservar esses recursos e ampliar a interoperabilidade, em vez de substituí-los.
