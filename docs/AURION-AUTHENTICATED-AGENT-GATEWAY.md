# AURION — Gateway autenticado de agentes (incremento experimental)

## O que foi implementado

`aurion_agent_gateway.py` é um serviço HTTP local, executável e autenticado que
faz a admissão de pedidos de agentes contra o Policy Evaluator v2. Não é apenas
um mock de interface: inicia um servidor, autentica credenciais, valida pedidos,
aplica limites, bloqueia replay de IDs e registra decisões numa cadeia de auditoria
encadeada por SHA-256.

**Importante: o gateway não executa ferramentas.** Uma decisão positiva significa
somente que o pedido passou pela autenticação e pelas regras de admissão e poderia
ser encaminhado a um executor separado. Nenhum shell, arquivo, processo, rede ou
endpoint é operado por este serviço.

## Controles atuais

- Identidade do agente derivada de token Bearer; o servidor guarda apenas SHA-256
  dos tokens, nunca o segredo em texto puro.
- Mapeamento explícito `agent_id -> token_sha256`; identidade não é aceita de
  cabeçalho arbitrário enviado pelo cliente.
- Política fail-closed do Policy Evaluator existente; ferramentas desconhecidas
  ou fora da allowlist são negadas.
- Limite de corpo de 64 KiB, JSON estrito, rejeição de chaves duplicadas e campos
  inesperados.
- Rate limit em memória por agente e bloqueio de replay de `request_id` por janela.
- Auditoria sem argumentos ou segredos, com hash encadeado, escrita append-only,
  permissões locais restritas e `fsync`. Se a auditoria falhar, a resposta é negada.
- Health endpoint público sem dados sensíveis; rota de autorização exige autenticação.
- Bind padrão em loopback. Bind remoto exige opt-in e confirmação de proxy TLS
  confiável por variável de ambiente.

## Preparar credencial

Gere localmente um token aleatório e calcule seu hash SHA-256. Não coloque o token
em Git, no navegador, no prompt de um agente ou no arquivo de política.

Exemplo de geração local:

```sh
python3 -c 'import secrets; print(secrets.token_urlsafe(48))'
```

Calcule o hash do token gerado sem publicá-lo:

```sh
python3 -c 'import getpass,hashlib; t=getpass.getpass("Token: "); print(hashlib.sha256(t.encode()).hexdigest())'
```

Configure a variável `AURION_GATEWAY_TOKEN_HASHES` como um objeto JSON com o
identificador do agente e o hash hexadecimal. Exemplo fictício:

```sh
export AURION_GATEWAY_TOKEN_HASHES='{"agent-lab":"<64-hex-sha256>"}'
```

O token em texto puro deve ser entregue ao agente por um gestor de segredos seguro
fora deste repositório. O exemplo acima não é uma credencial real.

## Executar localmente

```sh
python3 aurion_agent_gateway.py --host 127.0.0.1 --port 8765 --policy policies/agent-gateway-lab.json --audit ./case/gateway-audit.jsonl
```

Health check:

```sh
curl http://127.0.0.1:8765/health
```

Pedido de autorização (substitua o token localmente; não o cole em logs):

```sh
curl -X POST http://127.0.0.1:8765/v1/authorize \\
  -H 'Content-Type: application/json' \\
  -H 'Authorization: Bearer TOKEN_DO_AGENTE' \\
  -d '{"request_id":"lab-0001","tool":"read_inventory","args":{}}'
```

## Isolamento: o que existe e o que ainda falta

A barreira implementada é um gateway de admissão em processo separado, com bind
local por padrão e sem executor embutido. Isso reduz a superfície e evita que
uma requisição HTTP execute comandos. **Ainda não é um sandbox de sistema
operacional.** Não cria namespaces, containers, seccomp, AppArmor, SELinux,
cgroups ou isolamento de rede por si só.

Para exposição remota, coloque-o atrás de um proxy TLS mantido e endurecido,
com autenticação de transporte, firewall e limites de rede. O modo remoto é
bloqueado por padrão. Não exponha a porta diretamente à Internet. A política é
recommend-only por padrão; só forneça um arquivo de política explicitamente
revisado se quiser habilitar decisões elegíveis para um executor futuro.

Rate limit, replay cache e orçamento por agente são locais/em memória; o orçamento
é reservado de forma serializada dentro do processo para evitar gasto duplicado por
requisições concorrentes, mas reiniciar o serviço reinicia esses estados. A cadeia
de auditoria detecta alteração, remoção,
reordenação ou corrupção, mas SHA-256 sem chave não é assinatura e não protege
contra um administrador hostil que reescreva todo o arquivo. Faça cópias
protegidas da auditoria e controle o acesso ao host.

## Testes

```sh
python3 -m unittest discover -s tests -p 'test_aurion_agent_gateway.py' -v
python3 -m unittest discover -s tests -v
```

A suíte cobre autenticação, identidade, JSON ambíguo, replay, rate limit,
ferramenta desconhecida, ausência de execução, health check, integridade da
auditoria e falha de auditoria fail-closed. Os testes HTTP usam apenas loopback
e dados sintéticos.

## Estado operacional

Este incremento comprova um gateway local de autenticação e decisão, não um
firewall universal de agentes. Ainda faltam executor separado com allowlist
mínima, autenticação/assinatura de aprovação humana, persistência transacional
de orçamento e replay entre reinícios, isolamento OS/container por tarefa,
gestão/rotação/revogação de credenciais, TLS operacional, testes de concorrência,
fuzzing e auditoria independente. Não declarar proteção em tempo real até esses
controles serem implementados e validados em cada plataforma.


## Perfil de isolamento Linux

Foi adicionado um perfil systemd endurecido em `deploy/systemd/aurion-agent-gateway.service`, com identidade dinâmica sem privilégios, sistema de arquivos somente leitura, diretório de estado restrito, dispositivos e temporários privados, limites de recursos e filtro de rede limitado a loopback. Consulte `deploy/systemd/README.md`.

**O arquivo de serviço não está ativo só por existir no Git.** Ele precisa ser instalado e validado no host Linux. O filtro IP do systemd depende de suporte cgroup/eBPF; se indisponível, não deve ser tratado como barreira efetiva. A aplicação continua sem executor e escuta em 127.0.0.1.


## Ledger de segurança persistente (incremento)

O gateway agora usa SQLite local para persistir, em transações `BEGIN IMMEDIATE`,
a proteção contra replay, a janela de limitação por agente e o orçamento de
autonomia. Esses estados sobrevivem a reinicializações do processo. O banco
recusa caminho que seja link simbólico, habilita WAL + sincronização FULL e
aplica permissões restritas ao arquivo. Corrupção ou falha de gravação do estado
faz a admissão falhar fechada (HTTP 503), sem liberar execução.

Execução manual:

```sh
python3 aurion_agent_gateway.py --state-db /var/lib/aurion-gateway/state.sqlite3
```

A unidade systemd usa `StateDirectory=aurion-gateway` e aponta para
`/var/lib/aurion-gateway/state.sqlite3`. O usuário do serviço precisa manter
acesso de escrita apenas a esse diretório e ao arquivo de auditoria. Faça backup
consistente com o serviço parado; não copie apenas o arquivo principal enquanto
o SQLite estiver em WAL.

O ledger não armazena tokens, argumentos das ferramentas ou conteúdo de arquivos.
Ele não transforma o gateway em executor: `executor_invoked` continua falso e
nenhuma ação é executada no endpoint. O banco local não sincroniza entre várias
instâncias; use uma única instância do gateway até existir um armazenamento
transacional compartilhado e validado.
