# AURION INVESTIGA — análise offline de evidências

Extrai IPs, e-mails, domínios, URLs e resultados SPF/DKIM/DMARC visíveis em cabeçalhos. Processamento local, sem consultas externas.

Uso:
    python3 aurion_investiga.py amostra.eml servidor.log --case-id CASE-001 --operator "Analista" --output investigacao.json
    python3 -m unittest discover -s tests -v

Arquivos limitados a 10 MiB. Para .eml, são analisados cabeçalhos e linhas Received; para os demais, texto UTF-8. O relatório registra SHA-256, tamanho e posições dos indicadores.

Limites:
- Use somente evidências obtidas legalmente e dentro do escopo autorizado.
- Não tenta acessar contas, invadir caixas postais, descobrir senhas ou rastrear pessoas.
- Não realiza busca de endereço residencial nem enriquecimento de identidade.
- IP público não revela com precisão a localização de uma pessoa; pode representar NAT, VPN, proxy ou infraestrutura compartilhada.
- Cabeçalhos podem ser falsificados. SPF/DKIM/DMARC exigem interpretação no contexto do servidor receptor.
- Um indicador não prova autoria, intenção ou comprometimento.
- Preserve o original, trabalhe em cópia e registre operador, horário, origem e autorização.

Integrações futuras seguras: grafo de relações com proveniência, feeds públicos de IOC com origem/data, consulta passiva de DNS/ASN/WHOIS mediante fonte autorizada e trilha de auditoria.
