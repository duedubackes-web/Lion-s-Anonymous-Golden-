# LIONS LINK GUARD — static URL inspection

## Modes
- Default CLI mode performs offline URL structure triage.
- `--inspect` performs a bounded HTTP(S) fetch of public web pages for static inspection. It does not use a browser, execute JavaScript, submit forms, accept cookies, download files, or follow HTML meta-refresh.
- HTTP redirects are followed manually, validating DNS and public IP at every hop. Connections are pinned to the validated IP to reduce DNS-rebinding/SSRF risk.

## Safety boundaries
- Only HTTP/HTTPS and ports 80/443.
- Rejects DNS results that are not globally routable (private, loopback, link-local, reserved, multicast, unspecified).
- Maximum 3 HTTP redirects, 6-second socket timeout, 1 MB response cap.
- Only HTML/plain text is inspected; binary and other content types are metadata-only and never executed or saved.
- This is static inspection, not malware detonation. It cannot prove a page is safe and may miss cloaked or conditional threats.
- Do not use on the user's everyday browser or machine as an excuse to open a suspicious link manually.

## Run
```sh
python3 lions_link_guard.py --inspect "https://example.org/"
python3 -m unittest discover -s tests -p 'test_lions_link_inspector.py' -v
```

WhatsApp messages remain user-initiated: copy/share the URL into the scanner.
