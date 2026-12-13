# Aurion Integrated Architecture

## Camadas

- **Command Center**: painel executivo estático, responsivo e sem dependências externas. Indicadores ilustrativos estão marcados como demonstração; não representam telemetria real.
- **Casework / Forensics**: normaliza exportações JSON, JSONL, CSV e TSV para uma linha do tempo comum; registra SHA-256 dos arquivos recebidos. O fluxo é read-only na entrada.
- **Evidence Manifest**: inventário de hashes e verificação posterior de cópias.
- **Threat Intelligence**: correlação offline com indicadores fornecidos pelo analista.
- **VPN / WireGuard**: auditoria de configurações e gerador local de material de cliente.
- **Automação de qualidade**: GitHub Actions executa testes em cada atualização.

## Importar exportações forenses autorizadas

```sh
python3 aurion_casework.py ./export.csv ./events.json --case-id CASE-2026-001 --operator "Analista" --output ./case-2026-001.json
```

Formatos aceitos: JSON (lista ou `events`/`records`), JSONL, CSV e TSV. Campos comuns como `timestamp`, `time`, `date`, `device`, `source`, `event`, `action`, `message` e `description` são mapeados para o esquema Aurion. Campos não reconhecidos não são descartados do arquivo-fonte, mas não entram na linha do tempo normalizada. Datas sem fuso são interpretadas como UTC; datas não reconhecidas ficam sem horário e não são adivinhadas.

**Não é um parser UFDR.** A plataforma não abre arquivos proprietários UFDR diretamente. Exporte relatórios em formatos abertos a partir de uma ferramenta licenciada e autorizada; valide os campos e preserve o arquivo original. Não há extração de aparelho, bypass de bloqueio ou aquisição física/lógica.

## Preparar um perfil WireGuard local

Requer WireGuard tools (`wg`) instalado no computador. Gere primeiro o perfil com endpoint e chave pública do servidor que você controla:

```sh
python3 aurion_wireguard_profile.py --endpoint vpn.seudominio.com:51820 --server-public-key "CHAVE_PUBLICA_DO_SERVIDOR" --output-dir ./aurion-vpn-client
```

O script gera a chave privada localmente, grava `client.conf` com permissão restrita (0600) e grava o bloco de peer público que deve ser adicionado ao servidor. Não transmite dados, não instala pacotes, não modifica firewall e não ativa o túnel. O padrão `AllowedIPs` cobre somente a sub-rede privada da VPN; full-tunnel exige escolha explícita. Nunca envie `client.conf` ou a chave privada ao GitHub/chat.

Para ativar uma VPN real ainda é necessário servidor próprio, endereço público, WireGuard instalado nos dois lados, configuração de interface/peer, encaminhamento IP, regras de firewall/NAT, DNS, rotas e testes de conectividade e vazamento. Não existe servidor ou túnel provisionado por este repositório.

## Segurança e limites

- Use somente dados, dispositivos e redes sob autorização documentada.
- Preserve originais e faça análise sobre cópias.
- Hashes não comprovam origem, autoria nem ausência de adulteração anterior.
- O manifesto e relatórios são arquivos editáveis; armazene cópias assinadas ou em repositório de retenção controlado se precisar de maior garantia.
- Não envie evidências pessoais para serviços externos sem base legal e autorização.
