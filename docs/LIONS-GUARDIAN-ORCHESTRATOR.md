# LIONS Guardian Intelligence Orchestrator

O Guardian coordena três mecanismos existentes em uma saída única e explicável:

- **QIC**: correlação temporal e fusão determinística de sinais.
- **Hybrid R-Sentry**: triagem comportamental de cinco superfícies, incluindo atividade de arquivos, linhagem de processos, memória, filesystem e rede.
- **Risk Graph**: relações entre endpoint, processos, arquivos e achados.

## Executar

Com um arquivo JSONL local de eventos:

```bash
python3 aurion_guardian_orchestrator.py ~/.local/state/lions-sentinel/sentinel-247.jsonl \
  --case-id LIONS-LOCAL-001 \
  --output "$HOME/lions-guardian-report.json"
```

O relatório é criado com modo exclusivo; um arquivo existente não é sobrescrito.

## Como interpretar

O score final é o maior score entre QIC e R-Sentry. Os mecanismos podem avaliar os mesmos eventos, por isso os scores não são somados. A concordância é informativa, não uma confirmação independente. Toda classificação continua heurística e requer revisão humana.

## Segurança e limites

- Somente leitura; não mata processos, bloqueia rede, altera firewall, apaga ou coloca arquivos em quarentena.
- Não envia telemetria para fora do computador.
- Entrada limitada a 16 MiB e 100.000 eventos.
- Um score baixo não comprova ausência de malware.
- A orquestração não ativa sensores por si só: depende de eventos já coletados.
- Não é uma IA treinada, computação quântica real ou substituto de EDR validado.
