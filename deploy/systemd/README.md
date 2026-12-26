# Perfil de isolamento Linux com systemd

Este perfil endurece o processo do gateway quando instalado como serviço de
sistema. Ele **não instala nem ativa nada automaticamente** e não transforma o
gateway num executor. O objetivo é limitar o processo de admissão: usuário
dinâmico sem privilégios, sistema de arquivos somente leitura exceto pelo
diretório de auditoria, dispositivos privados, diretórios temporários privados,
proteções do kernel, limites de recursos e rede restrita a loopback.

## Pré-requisitos

- Linux com systemd moderno e suporte aos controles de sandbox usados pela unit.
- Repositório instalado em /opt/aurion-gateway, contendo
  aurion_agent_gateway.py e aurion_agent_control_plane.py.
- Política revisada em /etc/aurion-gateway/policy.json.
- Arquivo root-only /etc/aurion-gateway/agents.env com o mapa de hashes
  AURION_GATEWAY_TOKEN_HASHES. Nunca coloque tokens em texto puro neste arquivo.

## Instalação manual por administrador

1. Copie os dois módulos Python para /opt/aurion-gateway/.
2. Crie /etc/aurion-gateway/ e coloque ali a política e o arquivo de ambiente.
3. Garanta que agents.env seja legível somente por root (chmod 600).
4. Copie aurion-agent-gateway.service para
   /etc/systemd/system/aurion-agent-gateway.service.
5. Valide antes de iniciar:

   ```sh
   sudo systemd-analyze verify /etc/systemd/system/aurion-agent-gateway.service
   ```

6. Só depois da revisão do operador, habilite e inicie:

   ```sh
   sudo systemctl daemon-reload
   sudo systemctl enable --now aurion-agent-gateway.service
   sudo systemctl status aurion-agent-gateway.service
   ```

7. Verifique apenas pelo loopback:

   ```sh
   curl http://127.0.0.1:8765/health
   ```

## Limites e compatibilidade

- A unit bloqueia tráfego IPv4/IPv6 externo do processo e permite somente
  endereços de loopback. O filtro depende do suporte cgroup/eBPF do kernel e da
  versão/configuração do systemd; a documentação oficial alerta que, sem esse
  suporte, as regras IP podem não surtir efeito. O bind da aplicação permanece
  em 127.0.0.1 como segunda barreira.
- Se systemd-analyze verify ou o start falhar por diretiva não suportada,
  **não remova proteções às cegas**. Identifique a versão do systemd e revise
  uma variante compatível.
- ProtectSystem=strict torna a árvore do sistema somente leitura; o único
  diretório de dados previsto é /var/lib/aurion-gateway.
- DynamicUser=yes cria uma identidade de serviço sem login persistente.
- MemoryMax, CPUQuota, TasksMax e LimitNOFILE reduzem o impacto de
  esgotamento de recursos, mas não substituem monitoramento.
- O gateway continua sem executor. A política, rate limit, replay cache e
  orçamento do processo continuam sujeitos aos limites descritos na
  documentação principal.

## Evidência necessária antes de chamar de isolamento ativo

A unit no repositório é apenas configuração versionada. O isolamento só pode
ser considerado ativo depois que um administrador a instalar, validar no host,
iniciar o serviço e verificar os controles efetivos com systemctl show,
systemd-analyze security e testes de conectividade local/externa. Nenhuma
dessas ações foi executada neste commit.
