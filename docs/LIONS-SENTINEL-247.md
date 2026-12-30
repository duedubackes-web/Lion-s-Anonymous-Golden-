# LIONS SENTINEL 24/7

Serviço local opcional para Linux com systemd. O serviço coleta metadados de
processos, memória, sistemas de arquivos e conexões TCP a cada 60 segundos,
com correlação comportamental pelo Sentinel existente. Opcionalmente executa
uma varredura estática das pastas escolhidas pelo operador a cada 6 horas.

## Instalar

Na pasta clonada do repositório:

```sh
python3 install_lions_sentinel_247.py install
```

Para também varrer Downloads a cada 6 horas:

```sh
python3 install_lions_sentinel_247.py install --scan-root "$HOME/Downloads"
```

Repita `--scan-root` para incluir outras pastas. Comece por uma pasta pequena
e conhecida. Não selecione todo o disco inicialmente.

## Verificar

```sh
systemctl --user status lions-sentinel-247.service
journalctl --user -u lions-sentinel-247.service -f
```

Eventos locais: `$HOME/.local/state/lions-sentinel/sentinel-247.jsonl`.

Teste sem instalar serviço:

```sh
python3 aurion_sentinel_247.py --once
```

## Remover

```sh
python3 install_lions_sentinel_247.py uninstall
```

## Segurança e limites

O serviço é executado como usuário normal, não requer root, reinicia após
falhas e grava logs locais com permissões restritas e rotação. Não altera
firewall, não encerra processos, não executa arquivos, não coloca itens em
quarentena e não transmite telemetria. A varredura é estática e limitada pelo
motor Full Scan; falsos positivos e arquivos não observados são possíveis.

O serviço inicia com a sessão do usuário. Para continuar após logout, um
administrador pode habilitar explicitamente o linger com
`loginctl enable-linger "$USER"`; o instalador não faz essa alteração.
Nenhum software protege o computador desligado ou sem energia. A versão atual
é monitoramento contínuo de leitura, não contenção automática nem garantia de
detecção de todas as ameaças.
