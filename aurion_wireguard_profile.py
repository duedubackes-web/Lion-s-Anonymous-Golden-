#!/usr/bin/env python3
"""Generate WireGuard client material locally; never contacts a VPN server."""
from __future__ import annotations

import argparse
import base64
import ipaddress
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path


def validate_key(value: str, label: str) -> str:
    try:
        decoded = base64.b64decode(value, validate=True)
    except Exception as exc:
        raise ValueError(f"{label} precisa ser uma chave WireGuard Base64 válida.") from exc
    if len(decoded) != 32:
        raise ValueError(f"{label} deve representar exatamente 32 bytes.")
    return value


def validate_endpoint(value: str) -> str:
    if len(value) > 253 or any(char.isspace() for char in value):
        raise ValueError("Endpoint inválido.")
    if value.startswith("["):
        match = re.fullmatch(r"\[([0-9a-fA-F:]+)\]:(\d{1,5})", value)
        if not match:
            raise ValueError("IPv6 deve usar o formato [endereço]:porta.")
        ipaddress.IPv6Address(match.group(1))
        port = int(match.group(2))
    else:
        if value.count(":") != 1:
            raise ValueError("Use host-ou-IPv4:porta; IPv6 deve estar entre colchetes.")
        host, port_text = value.rsplit(":", 1)
        if not host or not re.fullmatch(r"[A-Za-z0-9.-]+", host):
            raise ValueError("Host inválido.")
        try:
            ipaddress.ip_address(host)
        except ValueError:
            if len(host) > 253 or any(not label or len(label) > 63 for label in host.split(".")):
                raise ValueError("Nome DNS inválido.")
        if not port_text.isdigit():
            raise ValueError("Porta inválida.")
        port = int(port_text)
    if not 1 <= port <= 65535:
        raise ValueError("Porta deve estar entre 1 e 65535.")
    return value


def render_client(private_key: str, server_key: str, endpoint: str, address: str, dns: str, allowed_ips: str) -> str:
    validate_key(server_key, "Chave pública do servidor")
    validate_endpoint(endpoint)
    network = ipaddress.ip_interface(address)
    allowed = [ipaddress.ip_network(item.strip(), strict=False) for item in allowed_ips.split(",")]
    if not allowed:
        raise ValueError("Informe ao menos uma rede AllowedIPs.")
    dns_values = [str(ipaddress.ip_address(item.strip())) for item in dns.split(",") if item.strip()]
    return (
        "[Interface]\n"
        f"PrivateKey = {private_key}\n"
        f"Address = {network}\n"
        + (f"DNS = {', '.join(dns_values)}\n" if dns_values else "")
        + "\n[Peer]\n"
        f"PublicKey = {server_key}\n"
        f"AllowedIPs = {', '.join(str(item) for item in allowed)}\n"
        f"Endpoint = {endpoint}\n"
        "PersistentKeepalive = 25\n"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True, help="Host ou IP público do seu servidor, com porta.")
    parser.add_argument("--server-public-key", required=True)
    parser.add_argument("--address", default="10.66.66.2/32")
    parser.add_argument("--dns", default="1.1.1.1")
    parser.add_argument("--allowed-ips", default="10.66.66.0/24", help="Padrão: somente a rede privada VPN; use 0.0.0.0/0, ::/0 apenas se desejar full-tunnel.")
    parser.add_argument("--output-dir", type=Path, default=Path("aurion-vpn-client"))
    args = parser.parse_args(argv)
    try:
        validate_key(args.server_public_key, "Chave pública do servidor")
        validate_endpoint(args.endpoint)
        if not shutil.which("wg"):
            raise RuntimeError("WireGuard tools (wg) não estão instalados. Instale-os no seu computador antes de gerar as chaves.")
        if args.output_dir.exists() and any(args.output_dir.iterdir()):
            raise FileExistsError("A pasta de saída já existe e não está vazia; escolha outra pasta.")
        args.output_dir.mkdir(parents=True, exist_ok=True)
        private = subprocess.run(["wg", "genkey"], check=True, capture_output=True, text=True).stdout.strip()
        validate_key(private, "Chave privada gerada")
        public = subprocess.run(["wg", "pubkey"], input=private + "\n", check=True, capture_output=True, text=True).stdout.strip()
        validate_key(public, "Chave pública gerada")
        config = render_client(private, args.server_public_key, args.endpoint, args.address, args.dns, args.allowed_ips)
        client_path = args.output_dir / "client.conf"
        peer_path = args.output_dir / "server-peer.conf"
        fd = os.open(client_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(config)
        fd = os.open(peer_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write("[Peer]\n")
            stream.write(f"# Identificador público do cliente Aurion\nPublicKey = {public}\n")
            stream.write(f"AllowedIPs = {args.address}\n")
        print(f"Perfil local criado em: {client_path}")
        print(f"Trecho para o servidor: {peer_path}")
        print("A chave privada não foi exibida nem enviada. A VPN ainda NÃO está conectada.")
        print("Adicione o peer ao servidor sob seu controle, configure firewall/rotas e teste DNS e vazamentos antes de usar.")
        return 0
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        print(f"aurion-wireguard: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
