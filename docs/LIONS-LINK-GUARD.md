# LIONS LINK GUARD

Offline static triage for URLs copied from WhatsApp, SMS, Telegram, email, and social messages.

## Run
```sh
python3 lions_link_guard.py "Mensagem recebida: https://exemplo.com/login"
python3 lions_link_guard.py --file mensagem.txt --output link-report.json
python3 -m unittest discover -s tests -p 'test_lions_link_guard.py' -v
```

Checks URL structure for shorteners, IP hosts, embedded credentials, unusual schemes/ports, Punycode/Unicode, suspicious path terms, brand mentions and executable-download extensions.

## WhatsApp workflow
1. Copy the message or link in WhatsApp.
2. Paste the text into LIONS LINK GUARD.
3. Review the risk signals before opening anything.

This version does not read WhatsApp notifications, intercept chats or monitor messages in the background. Android integration requires a separately installed app and explicit user-granted permissions, preferably a user-initiated Share/Send-to flow. Do not request Accessibility or notification access merely to claim automatic scanning.

## Safety
No URL is opened, fetched, DNS-resolved or sent to a reputation provider. Heuristic scores are not proof: low risk is not a safety guarantee, and high risk is not a confirmed fraud verdict. Verify financial requests through the institution's official app/site reached independently.
