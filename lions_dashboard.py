#!/usr/bin/env python3
"""Open the Lions Sentinel dashboard from a loopback-only local web server."""
from __future__ import annotations

import argparse
import socket
import threading
import time
import webbrowser
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class QuietHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args) -> None:
        print("HTTP:", format % args)


def build_server(web_root: str | Path, port: int = 8765) -> ThreadingHTTPServer:
    root = Path(web_root).resolve(strict=True)
    if not root.is_dir():
        raise ValueError("web_root precisa ser uma pasta existente")
    handler = partial(QuietHandler, directory=str(root))
    last_error = None
    for candidate in range(port, min(port + 20, 65536)):
        try:
            # Explicit loopback binding: the dashboard is not exposed to the LAN.
            return ThreadingHTTPServer(("127.0.0.1", candidate), handler)
        except OSError as error:
            last_error = error
    raise OSError(f"Nenhuma porta local disponível a partir de {port}: {last_error}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Abre o painel Lions Sentinel no navegador")
    parser.add_argument("--port", type=int, default=8765, help="Porta inicial (padrão: 8765)")
    parser.add_argument("--no-browser", action="store_true", help="Não tentar abrir o navegador automaticamente")
    args = parser.parse_args(argv)
    if not 1024 <= args.port <= 65535:
        parser.error("--port deve estar entre 1024 e 65535")

    web_root = Path(__file__).resolve().parent / "web"
    dashboard = web_root / "lions-sentinel-dashboard.html"
    if not dashboard.is_file():
        parser.exit(2, "Painel não encontrado em web/lions-sentinel-dashboard.html\n")

    server = build_server(web_root, args.port)
    url = f"http://127.0.0.1:{server.server_address[1]}/lions-sentinel-dashboard.html"
    print("Lions Sentinel disponível somente neste computador.")
    print(f"Endereço: {url}")
    print("Selecione lions-sentinel-watch.json no painel. Para encerrar, pressione Ctrl+C.")
    if not args.no_browser:
        # Give desktop browser launchers a moment; always print the URL as fallback.
        threading.Timer(0.4, lambda: webbrowser.open_new_tab(url)).start()
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        print("\nEncerrando o servidor local...")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
