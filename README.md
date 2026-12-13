# Lion's Anonymous Golden

Ferramenta local para triagem de registros AVC do SELinux. Agrupa ocorrências pelo tipo de origem, pelo tipo de destino, pela classe do objeto, pelas permissões e pelo modo registrado. Os grupos mais recorrentes aparecem primeiro.

## Executar

Requer Python 3.9 ou posterior. A ferramenta usa a biblioteca padrão do Python.

```sh
python3 avc_review.py exemplo.log
python3 avc_review.py exemplo.log --format aurion --asset "Portal" > eventos.json
```

Substitua `exemplo.log` por um export bruto de auditoria autorizado. A entrada aceita registros AVC e USER_AVC com campos `scontext`, `tcontext` e `tclass`. Use `-` para ler a entrada padrão.

- **report** lista as ocorrências por grupo e o primeiro e último horário observado.
- **aurion** exporta um evento por grupo com horário válido para importar em **Aurion Evidências → Linha do tempo**.

Em registros com `permissive=1`, a decisão foi observada em modo permissivo. A recorrência por grupo ajuda a priorizar a conferência do contexto, da configuração do serviço e da política aplicável. A ferramenta somente lê os logs e produz relatórios.

## Testar

```sh
python3 -m unittest discover -s tests -v
```

## Referência

[SELinuxProject/selinux — Fix Policy Problems](https://github.com/SELinuxProject/selinux/wiki/Fix-Policy-Problems)

## Processamento em lote

```sh
python3 avc_batch.py exemplo.log --output caso.zip --asset "Portal"
```

Informe vários caminhos para processar mais de um log. O ZIP contém:

- `provenance.json` com o SHA-256 dos bytes analisados, o tamanho do arquivo, as contagens e os caminhos dos resultados.
- `reports/` com um relatório por entrada processada.
- `aurion/` com arquivos JSON prontos para importar na linha do tempo. Cada parte respeita os limites do importador.

Uma falha de leitura aparece no manifesto e resulta no código de saída 2. Os relatórios das entradas válidas continuam disponíveis. Escolha um caminho de saída novo em um sistema de arquivos que suporte links físicos, como ext4 ou NTFS. O lote preserva o arquivo existente quando o nome já está em uso.

Referência de arquitetura: [Apache NiFi — Data Provenance](https://nifi.apache.org/nifi-docs/user-guide.html#data-provenance).

## Painel local do Aurion Cyber

Abra `web/index.html` no navegador para acessar Triagem de logs web, Central de evidências, Senhas e histórico Git e Simulador Enigma. O analisador SELinux continua disponível pela linha de comando. Para cruzar dados, exporte os eventos da triagem web ou do lote SELinux e importe o JSON na Central de evidências.

O laboratório do painel verifica SHA-256 com dois vetores conhecidos. Ele mede 21 chamadas por tamanho após uma chamada de aquecimento e exporta as amostras e medianas. O tempo inclui a chamada à Web Crypto e pode variar conforme navegador e hardware. Nenhum arquivo pessoal é usado no benchmark. Se o navegador restringir Web Crypto ao abrir o HTML local, execute `python3 -m http.server 8000 --bind 127.0.0.1 --directory web` e abra `http://127.0.0.1:8000/`.

Referência para o desenho do laboratório: [nsacyber/simon-speck-supercop](https://github.com/nsacyber/simon-speck-supercop).

Identificador do projeto: `7x77`.

## Investigação de arquivos

No painel Aurion, abra **Investigação de arquivos**. Os botões identificam formatos por assinatura binária, verificam SHA-256 com uma referência opcional e exportam um evento para a Central de evidências. Arquivos são processados localmente, até 32 MiB, sem execução ou extração de conteúdo. A identificação é preliminar. Use o exemplo sintético para testar.

O visualizador hexadecimal lê apenas a janela solicitada de até 256 bytes. É possível navegar por páginas e saltar para um deslocamento decimal ou hexadecimal. O relatório continua exportando os dados de triagem, sem anexar a janela de bytes.

## Inventário de serviços

No painel web, importe duas coletas JSON do mesmo ambiente. O comparador identifica adições, remoções e mudanças no serviço declarado por ativo, porta e transporte. Campos ausentes de transporte formam uma chave própria. Use duas coletas com o mesmo formato e escopo. A exportação é compatível com a linha do tempo da Central de Evidências.

## Mesa de fontes

Registre o link público, as datas de origem e publicação, o achado e sua verificação. Salve o dossiê JSON para retomar o trabalho. A importação mescla por URL e atualiza registros coincidentes. Exporte os resultados filtrados para a linha do tempo. A página não recupera documentos automaticamente.

## Revisão de runtimes Java

Use `python3 java_review.py inventario.json catalogo.json --format aurion > eventos-java.json` para revisar metadados já coletados e encaminhar os resultados para a Central de Evidências.

Os dois arquivos devem conter listas JSON. Cada registro requer `vendor`, `runtime`, `arch` e `build`. No inventário, inclua `asset`. No catálogo, inclua `reference` com o boletim ou registro de aprovação consultado pela equipe.

A revisão compara o build completo com o catálogo fornecido. Se houver correspondência, o relatório registra a referência. Sem correspondência, pede revisão. O resultado representa a cobertura do catálogo e não determina se um runtime é vulnerável.

Referência para triagem do Java4Shell: [CISA — CVE-2026-114938](https://content.govdelivery.com/accounts/USDHSCISA/bulletins/4332a87).


## Defesa, auditoria, inteligência e VPN

A branch de evolução adiciona auditoria local de configuração WireGuard e correlação offline de indicadores em logs autorizados.

- `python3 aurion_vpn_audit.py caminho/cliente.conf` — verifica a estrutura sem imprimir chaves privadas.
- `python3 aurion_threat_intel.py logs/autorizado.log --iocs iocs-sinteticos.json` — correlaciona indicadores fornecidos pelo analista.
- `python3 -m unittest discover -s tests -v` — executa a suíte de testes.

O painel web inclui interfaces locais para os dois módulos. A ferramenta VPN não instala nem conecta um túnel: implantação real exige servidor controlado pelo operador e chaves geradas localmente. Consulte [docs/DEFENSE-INTELLIGENCE.md](docs/DEFENSE-INTELLIGENCE.md). Os IOC de exemplo são sintéticos e reservados para documentação.


## Aurion Forensics — manifesto de evidências

Crie um inventário SHA-256 de arquivos autorizados e verifique uma cópia de trabalho sem alterar a origem:

```sh
python3 aurion_evidence.py create ./caso-001 --output ./manifesto-caso-001.json --case-id CASE-001
python3 aurion_evidence.py verify ./copia-caso-001 --manifest ./manifesto-caso-001.json
```

O manifesto registra caminhos relativos, tamanhos e hashes; a verificação sinaliza arquivos íntegros, alterados, ausentes e não listados. O comando retorna código 2 para divergências. Consulte [docs/FORENSICS-EVIDENCE.md](docs/FORENSICS-EVIDENCE.md).

**Limite forense:** SHA-256 compara bytes com um manifesto apresentado; não comprova origem, autoria ou ausência de adulteração anterior. O manifesto não é assinado nem imutável. Preserve a fonte original, documente autorização e operador e guarde o manifesto separadamente.


## AURION Command Center e Casework

O painel executivo local foi atualizado em `web/index.html`. Os indicadores visuais são explicitamente demonstrativos; não representam monitoramento em tempo real. A Central Forense do painel processa arquivos no navegador, sem envio de rede, e normaliza exportações abertas para uma linha do tempo.

Também existe uma versão CLI:

```sh
python3 aurion_casework.py ./relatorio.csv ./eventos.json --case-id CASE-001 --operator "Analista" --output ./case-001.json
```

Entradas aceitas: JSON, JSONL, CSV e TSV, até 25 MiB e 100 mil registros por arquivo. O programa registra SHA-256 do export e normaliza campos comuns. Ele **não abre UFDR diretamente**. Exporte relatórios autorizados de uma ferramenta licenciada para formato aberto e preserve o original. A normalização não valida a autenticidade do relatório nem interpreta todos os campos específicos de cada fabricante.

## Preparação local de WireGuard

Com WireGuard tools (`wg`) já instalado e uma chave pública de servidor sob seu controle:

```sh
python3 aurion_wireguard_profile.py --endpoint vpn.seudominio.com:51820 --server-public-key "CHAVE_PUBLICA_DO_SERVIDOR" --output-dir ./aurion-vpn-client
```

O utilitário gera localmente o par de chaves do cliente, grava a chave privada em `client.conf` com permissão 0600 e cria `server-peer.conf` com a chave pública. Não transmite a chave, não instala WireGuard, não configura firewall nem ativa o túnel. O padrão de rota cobre somente a sub-rede VPN. Para detalhes e requisitos do servidor, consulte [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

**Nunca publique `client.conf`, chaves privadas ou arquivos de evidência no repositório.** A VPN só estará operacional após configurar servidor, peer, roteamento, firewall/NAT e DNS e executar testes.


## AURION INVESTIGA — indicadores de evidências

A página `web/aurion-investiga.html` permite triagem local no navegador. Para análise com SHA-256, cabeçalhos .eml e relatório estruturado, use `aurion_investiga.py`. Consulte [docs/AURION-INVESTIGA.md](docs/AURION-INVESTIGA.md). O módulo não acessa contas, não quebra senhas e não faz enriquecimento de identidade ou endereço residencial.
