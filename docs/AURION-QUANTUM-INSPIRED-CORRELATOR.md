# AURION Quantum-Inspired Correlator (QIC)

O QIC adiciona uma camada de correlação defensiva e explicável aos eventos
JSONL do AURION. O nome "quantum-inspired" descreve a inspiração em fusão
probabilística de evidências e análise de relações; **não** significa execução
em hardware quântico, IA consciente ou classificação infalível.

## Uso

```sh
python3 aurion_quantum_correlator.py aurion-events.jsonl
python3 aurion_quantum_correlator.py aurion-events.jsonl --window 600 --output qic-report.json
```

O relatório agrupa sinais do mesmo ativo dentro de uma janela temporal,
limita a contribuição de repetições da mesma classe e mostra quais evidências
motivaram cada pontuação. A pontuação é uma prioridade heurística, não uma
probabilidade estatística de infecção.

## Segurança e limites

- Somente leitura; não encerra processos, bloqueia rede ou altera arquivos.
- Entrada limitada a 16 MiB e 100 mil eventos.
- Não executa arquivos nem segue instruções contidas nos eventos.
- Achados exigem validação humana e contexto adicional.
- Ação recomendada é revisar/coletar contexto; contenção automática permanece
  fora deste módulo.
- A correlação depende da qualidade da telemetria e pode produzir falsos positivos.

## Testes

```sh
python3 -m unittest discover -s tests -p 'test_aurion_quantum_correlator.py' -v
```
