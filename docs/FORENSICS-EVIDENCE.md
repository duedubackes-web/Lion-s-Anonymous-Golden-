# Aurion Forensics — Manifesto de evidências

## Objetivo

Registrar a integridade de arquivos coletados em uma investigação autorizada. O módulo calcula SHA-256 em fluxo (sem carregar arquivos inteiros na memória), cria um manifesto JSON e compara uma cópia de trabalho com esse registro.

## Comandos

Criar manifesto de um diretório:

```sh
python3 aurion_evidence.py create ./caso-001 --output ./manifesto-caso-001.json --case-id CASE-001
```

Criar manifesto de um arquivo:

```sh
python3 aurion_evidence.py create ./evidencia.bin --output ./evidencia.manifest.json
```

Verificar uma cópia:

```sh
python3 aurion_evidence.py verify ./copia-caso-001 --manifest ./manifesto-caso-001.json
```

O código de saída é 0 quando não há arquivos alterados, ausentes ou extras; é 2 quando a conferência encontra divergências ou ocorre erro. Arquivos extras são reportados como `unlisted`, mas não alteram a flag de integridade dos arquivos listados.

## Regras de preservação

- Use somente arquivos que você está autorizado a coletar e analisar.
- Preserve a mídia original; trabalhe sobre cópia controlada.
- Guarde o manifesto em local separado da evidência e registre operador, data, origem, autorização e método de aquisição.
- O manifesto não é assinado nem imutável. Um agente com acesso de escrita pode alterar evidência e manifesto.
- SHA-256 demonstra igualdade de bytes em relação ao manifesto apresentado; não comprova autoria, procedência, data original ou ausência de adulteração anterior.
- Links simbólicos são ignorados em diretórios para evitar seguir referências para fora do escopo.
- Não inclua dados pessoais desnecessários em nomes de arquivos, IDs de caso ou relatórios.

## Testes

```sh
python3 -m unittest tests.test_aurion_evidence -v
```
