# Aurion — Timeline, anti-forensics e correlação de entidades

## Estado desta entrega

Os módulos abaixo são funções locais e determinísticas, cobertas por testes com dados sintéticos:

- `detection/anti_forensics.py`: heurísticas para ordenar metadados e revisar referências explicitamente marcadas como não alocadas.
- `correlation/timeline.py`: normalização de eventos para UTC e ordenação estável.
- `correlation/entity_graph.py`: grafo de coocorrência de entidades e candidatos a âncora entre artefatos distintos.

Eles ainda não estão conectados a um pipeline unificado de aquisição ou ao gerador de laudos. A integração com a UI será uma etapa separada.

## 1. Triagem anti-forense

### Ordem de timestamps

`detect_timestamp_order(records)` recebe registros que já contenham `mtime` e `ctime` numéricos em segundos Unix. Quando `mtime < ctime`, retorna o indicador `mtime_before_ctime` com severidade baixa.

**Isso não prova manipulação.** Em sistemas Unix-like, `ctime` normalmente indica alteração de metadados do inode, não criação do arquivo. Cópia, restauração, extração, alteração de permissões e outros processos legítimos podem produzir essa ordem. O significado de `ctime` também varia por plataforma e sistema de arquivos. A conclusão exige contexto, fonte de aquisição e comparação com outros artefatos.

### Referências a espaço não alocado

`detect_unallocated_references(records)` só sinaliza conflito quando a entrada declara explicitamente `allocation_state: "free"` ou `"unallocated"` e `referenced: true`.

O módulo **não** percorre discos, não interpreta estruturas internas, não encontra uma free list e não recupera dados apagados. O estado de alocação deve vir de um parser externo documentado, executado sobre uma imagem adquirida de forma autorizada. A proveniência e a versão desse parser devem acompanhar a evidência.

## 2. Linha do tempo

`normalize_timeline(events)` aceita eventos canônicos e o formato legado da Central de Evidências:

```json
{
  "data": "2026-12-14T09:30:00-03:00",
  "ativo": "Portal",
  "origem": "Auditoria",
  "mensagem": "Revisão registrada"
}
```

Campos padronizados resultantes:

- `timestamp_utc`: instante convertido para UTC.
- `timestamp_source_field`: campo de origem utilizado.
- `source`, `asset`, `summary`: espelhos normalizados dos campos legados ou canônicos.

São aceitos timestamps ISO 8601 com fuso explícito e epoch numérico em **segundos**. Datas sem fuso são rejeitadas, não interpretadas no fuso horário do computador. Valores numéricos nunca são presumidos como milissegundos. Entradas inválidas ficam em `rejected`, com índice e motivo.

## 3. Grafo de entidades

Cada evento pode trazer `entities` como lista de objetos `{"type": "...", "value": "..."}`. Exemplo sintético:

```json
{
  "event_id": "evt-001",
  "evidence_hash": "sha256:artifact-a",
  "entities": [
    {"type": "account", "value": "account-lab-01"},
    {"type": "device", "value": "device-lab-01"}
  ]
}
```

O identificador de nó é um SHA-256 determinístico do tipo e do valor exatos. O grafo preserva o valor para revisão local. Arestas significam apenas **coocorrência no mesmo evento**; não representam identidade, propriedade, causalidade ou autoria.

### Candidatos a âncora

`find_anchors(graph, minimum_evidence=2)` exige que a mesma entidade apareça em pelo menos dois valores distintos de `evidence_hash` ou `evidence_ref`. Vários eventos extraídos do mesmo artefato contam como uma única origem. Sem referência de evidência, o evento não aumenta o suporte de uma âncora.

O resultado é uma lista de pontos para revisão, não uma probabilidade calibrada nem uma identificação de pessoa. Antes de qualquer conclusão, o perito deve avaliar independência das fontes, qualidade da aquisição, possibilidade de cópia entre artefatos, homônimos, reutilização de contas e hipóteses alternativas.

## 4. Execução dos testes

O repositório utiliza somente a biblioteca padrão do Python:

```bash
python -m unittest discover -s tests -v
```

Os novos testes usam valores e artefatos sintéticos. Não há acesso de rede, consulta a contas, coleta de credenciais, leitura de dispositivos ou transmissão de evidências.
