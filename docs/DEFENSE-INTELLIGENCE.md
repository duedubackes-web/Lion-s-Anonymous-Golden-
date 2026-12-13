# Aurion Cyber — Defesa, auditoria e inteligência

## Escopo
Use somente ativos próprios ou cobertos por autorização escrita. Registre responsável, janela, ativos permitidos, exclusões, contato de emergência e critérios de interrupção. Não use os módulos para acesso clandestino, persistência, evasão ou exfiltração.

## Ciclo de investigação
1. Autorizar e delimitar o caso.
2. Preservar a fonte original e calcular SHA-256.
3. Trabalhar sobre cópia controlada.
4. Registrar ferramenta, versão, operador, horário UTC e parâmetros.
5. Correlacionar eventos e indicadores com contexto.
6. Revisar falsos positivos e limitações.
7. Exportar relatório e manter cadeia de custódia.

## Módulos
- **VPN Config Audit:** auditor local, somente leitura, de arquivos WireGuard. Não cria chaves, não conecta túneis, não instala serviços e não transmite configurações. Nunca compartilhe PrivateKey ou PresharedKey.
- **Threat Intel Correlator:** cruza logs autorizados com IOC JSON fornecido pelo analista. Correlação offline e exata; um match não prova comprometimento.
- **Attack Surface Validation:** revisar inventários autorizados, portas e serviços; validação não destrutiva e limitada ao escopo.

## VPN WireGuard
Este repositório oferece auditoria de configuração, não hospedagem de VPN. Um túnel real exige servidor sob seu controle, instalação do WireGuard por fonte oficial, chaves geradas localmente com wg genkey/wg pubkey, firewall restritivo, encaminhamento e testes de DNS/rotas. Nunca envie chaves privadas ao GitHub, chat ou relatórios. Comece com split-tunnel e redes autorizadas. Rotas 0.0.0.0/0 e ::/0 enviam todo o tráfego pelo peer e exigem revisão.

## Comandos
    python3 aurion_vpn_audit.py caminho/cliente.conf
    python3 aurion_threat_intel.py logs/autorizado.log --iocs iocs-sinteticos.json
    python3 -m unittest discover -s tests -v

Exemplos devem usar endereços reservados para documentação e domínios .invalid/.test, nunca indicadores operacionais reais.
