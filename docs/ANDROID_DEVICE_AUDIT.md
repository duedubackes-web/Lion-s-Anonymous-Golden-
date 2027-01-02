# Auditoria Android do LIONS (somente leitura)

## O que esta etapa faz

`aurion_android_device_audit.py` consulta um Android conectado por ADB e gera um JSON local com:
- fabricante/modelo/versão Android e fingerprint de build;
- estado reportado de Verified Boot, bloqueio do bootloader e propriedades de segurança;
- se a depuração USB está habilitada;
- inventário de nomes de pacotes de aplicativos de terceiros e instalador informado pelo Android.

Não precisa de root. Não instala APK, não remove nem altera aplicativos, não lê fotos, mensagens, contatos ou arquivos pessoais, não captura tráfego e não envia dados para a nuvem.

**Importante:** isto é uma auditoria inicial de metadados e postura de segurança, não uma varredura antimalware completa de APKs. Instalador desconhecido ou permissão legítima não prova infecção.

## Requisitos

- Computador Linux com Android Platform Tools (`adb`) instalado.
- Cabo USB de dados.
- No telefone, aceitar explicitamente a chave RSA do computador quando o Android solicitar.

## Preparar o Infinix (Android 15)

1. Abra **Configurações → Meu telefone / Sobre o telefone**.
2. Toque sete vezes em **Número da versão** (o nome pode variar) para habilitar as opções do desenvolvedor.
3. Abra **Configurações → Sistema → Opções do desenvolvedor** (a localização pode variar).
4. Ative **Depuração USB** somente durante a auditoria.
5. Conecte o telefone ao computador por cabo USB e selecione transferência de dados, se solicitado.
6. Desbloqueie o telefone e confirme a janela **Permitir depuração USB** apenas se reconhecer o computador.

## Executar no computador

Na pasta clonada do repositório:

```bash
adb devices
```

Confirme que aparece exatamente um dispositivo com estado `device`. Em seguida:

```bash
python3 aurion_android_device_audit.py --output "$HOME/lions-android-audit.json"
```

O relatório é criado sem sobrescrever um arquivo existente. Para repetir, use outro nome de arquivo. Não publique o JSON: ele contém a lista de aplicativos instalados.

Ao terminar, desligue **Depuração USB** nas Opções do desenvolvedor e, se desejar, revogue as autorizações de depuração USB.

## Próximas etapas

Uma etapa posterior pode analisar, com consentimento e limites explícitos, metadados de permissões e origem de instalação com maior profundidade, e comparar hashes de APKs obtidos manualmente. Não se deve prometer detecção de spyware sem análise real dos artefatos e validação dos resultados.
