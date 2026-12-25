"""AURION Network Guard: passive, read-only Linux network inventory.

The collector inventories interfaces, routes and socket metadata from procfs/sysfs.
It does not capture packets, inspect payloads, scan remote hosts, block traffic,
identify people behind VPNs, or change firewall/VPN configuration. VPN use is
reported as context, never as evidence of malicious activity.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

SCHEMA = "aurion.network.guard.v1"
VPN_HINTS = ("tun", "tap", "wg", "tailscale", "zt", "zerotier", "utun", "ppp", "nordlynx")
PROXY_HINTS = ("openvpn", "wireguard", "wg-quick", "tailscaled", "zerotier", "ssh", "tor", " redsocks")


def _read(path: Path, limit: int = 1_000_000) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:limit]
    except OSError:
        return ""


def _decode_address(raw: str, ipv6: bool = False) -> str:
    """Decode procfs hex socket addresses using Linux native little-endian words."""
    try:
        address_hex, port_hex = raw.rsplit(":", 1)
        port = int(port_hex, 16)
        if ipv6:
            chunks = [bytes.fromhex(address_hex[i:i + 8]) for i in range(0, 32, 8)]
            packed = b"".join(chunk[::-1] for chunk in chunks)
            address = str(ipaddress.IPv6Address(packed))
        else:
            address = str(ipaddress.IPv4Address(bytes.fromhex(address_hex)[::-1]))
        return address, port
    except (ValueError, TypeError):
        raise ValueError("invalid procfs socket address") from None


def parse_socket_table(text: str, protocol: str, ipv6: bool = False) -> list[dict[str, Any]]:
    rows = []
    for line in text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 10:
            continue
        try:
            local, remote = _decode_address(fields[1], ipv6), _decode_address(fields[2], ipv6)
            state = fields[3]
            inode = int(fields[9])
        except (ValueError, IndexError):
            continue
        state_name = {"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV",
                      "06": "TIME_WAIT", "0A": "LISTEN"}.get(state, state)
        rows.append({
            "protocol": protocol, "local_address": local[0], "local_port": local[1],
            "remote_address": remote[0], "remote_port": remote[1],
            "state": state_name, "inode": inode,
        })
    return rows


def collect_network(proc_root: Path = Path("/proc"), sys_root: Path = Path("/sys")) -> dict[str, Any]:
    net_root = proc_root / "net"
    interfaces = []
    net_dir = sys_root / "class" / "net"
    try:
        names = sorted(p.name for p in net_dir.iterdir() if p.is_dir() or p.is_symlink())
    except OSError:
        names = []
    for name in names:
        lower = name.lower()
        interfaces.append({
            "name": name,
            "vpn_hint": any(lower.startswith(hint) or hint in lower for hint in VPN_HINTS),
            "classification": "vpn_or_tunnel_name_hint" if any(
                lower.startswith(hint) or hint in lower for hint in VPN_HINTS
            ) else "unclassified",
        })

    routes = []
    route_text = _read(net_root / "route", 256_000)
    for line in route_text.splitlines()[1:]:
        fields = line.split()
        if len(fields) < 8:
            continue
        try:
            destination = str(ipaddress.IPv4Address(bytes.fromhex(fields[1])[::-1]))
            gateway = str(ipaddress.IPv4Address(bytes.fromhex(fields[2])[::-1]))
            flags = int(fields[3], 16)
            metric = int(fields[6])
        except (ValueError, IndexError):
            continue
        routes.append({"interface": fields[0], "destination": destination,
                       "gateway": gateway, "flags": flags, "metric": metric})

    sockets = []
    for filename, protocol, ipv6 in (
        ("tcp", "tcp", False), ("tcp6", "tcp", True),
        ("udp", "udp", False), ("udp6", "udp", True),
    ):
        sockets.extend(parse_socket_table(_read(net_root / filename), protocol, ipv6))

    vpn_interfaces = [item["name"] for item in interfaces if item["vpn_hint"]]
    vpn_routes = [route for route in routes if route["interface"] in vpn_interfaces]
    established = [item for item in sockets if item["state"] == "ESTABLISHED"]
    listeners = [item for item in sockets if item["state"] == "LISTEN"]

    signals = []
    if vpn_interfaces:
        signals.append({
            "category": "vpn_tunnel_interface_observed", "severity": "info",
            "title": "Interface com nome compatível com túnel/VPN",
            "detail": {"interfaces": vpn_interfaces},
            "interpretation": "Contexto de rede; não indica ataque nem identifica o operador remoto.",
            "status": "review_required",
        })
    if vpn_routes:
        signals.append({
            "category": "vpn_route_observed", "severity": "info",
            "title": "Rota associada a interface com indício de túnel",
            "detail": {"routes": vpn_routes[:100]},
            "interpretation": "Verifique se a rota corresponde à VPN autorizada pelo administrador.",
            "status": "review_required",
        })

    return {
        "schema": SCHEMA, "generated_at": datetime.now(timezone.utc).isoformat(),
        "read_only": True, "host": {"system": platform.system(), "release": platform.release()},
        "summary": {"interface_count": len(interfaces), "vpn_name_hints": len(vpn_interfaces),
                    "route_count": len(routes), "socket_count": len(sockets),
                    "established_count": len(established), "listener_count": len(listeners)},
        "interfaces": interfaces, "routes": routes, "sockets": sockets, "signals": signals,
        "limitations": [
            "Snapshot pontual; não captura pacotes, DNS, conteúdo ou tráfego criptografado.",
            "Nomes de interface são apenas heurísticas; VPN pode usar nomes comuns e falsos positivos são possíveis.",
            "Não identifica a pessoa por trás de VPN, proxy, NAT ou endereço IP.",
            "Não classifica uma conexão como maliciosa sem contexto, reputação e correlação temporal.",
            "Permissões do sistema podem ocultar interfaces, rotas ou sockets.",
        ],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AURION Network Guard: inventário de rede Linux somente leitura.")
    parser.add_argument("--output", help="arquivo JSON novo; omita para stdout")
    args = parser.parse_args(argv)
    report = collect_network()
    payload = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        target = Path(args.output)
        if target.exists():
            parser.error(f"arquivo já existe: {target}")
        try:
            target.write_text(payload, encoding="utf-8")
        except OSError as exc:
            parser.exit(1, f"falha ao gravar relatório: {exc}\n")
    else:
        sys.stdout.write(payload)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
