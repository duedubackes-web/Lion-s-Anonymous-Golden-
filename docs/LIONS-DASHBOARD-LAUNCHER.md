# Lions Sentinel Dashboard Launcher

Para abrir o painel sem precisar iniciar o servidor e abrir o navegador em etapas separadas:

```sh
cd ~/Lions-Anonymous-Test
python3 lions_dashboard.py
```

O utilitário inicia um servidor HTTP temporário ligado exclusivamente a
`127.0.0.1`, tenta abrir o navegador padrão e imprime o endereço como alternativa.
Se a porta 8765 estiver ocupada, tenta as próximas 19 portas. Não instala
serviços, não inicia com o sistema e não expõe o painel à rede local.

No painel, selecione o relatório JSON gerado pelo Sentinel, por exemplo
`~/lions-sentinel-watch.json`. O arquivo é lido pelo navegador localmente;
não é enviado ao servidor. Encerre com `Ctrl+C`.

Se o navegador não abrir automaticamente, copie o endereço `http://127.0.0.1:...`
impresso no terminal e cole-o na barra de endereços do navegador.

Teste:

```sh
python3 -m unittest discover -s tests -p 'test_lions_dashboard.py' -v
```
