# AURION no Android — instalação como aplicativo web

Depois que esta versão for publicada em HTTPS:

1. Abra o endereço do painel no Chrome do Android.
2. Abra o menu ⋮ e escolha **Instalar app** ou **Adicionar à tela inicial**.
3. Confirme. O AURION aparecerá como aplicativo independente.
4. Abra o app e importe relatórios exportados do computador.

## O que esta versão faz

- Interface responsiva para celular.
- Instalação PWA e cache do shell para abrir a interface quando estiver offline.
- Relatórios importados são processados no navegador; o painel não os envia automaticamente.

## Limites

Instalar a interface PWA não instala um antivírus Android nem dá acesso ao sistema de arquivos, memória, aplicativos ou processos do telefone. O coletor atual de Android roda em um computador autorizado via ADB e lê somente propriedades documentadas no projeto. Um agente Android nativo, com permissões explícitas e testes próprios, é uma etapa separada.

A interface não deve ser apresentada como proteção em tempo real do telefone.
