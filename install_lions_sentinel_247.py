"""Install the LIONS Sentinel 24/7 as a hardened systemd user service."""
from __future__ import annotations
import argparse, shutil, subprocess, sys
from pathlib import Path

UNIT_NAME = "lions-sentinel-247.service"

def _quote(value: str) -> str:
    if "\n" in value or "\r" in value: raise ValueError("Argumento com quebra de linha não permitido.")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'

def build_unit(python: str, script: str, state_dir: str, roots: list[str],
               interval: int = 60, scan_every: int = 21600) -> str:
    command = " ".join([_quote(python), _quote(script), "--interval", str(interval),
                        "--scan-every", str(scan_every), "--state-dir", _quote(state_dir)] +
                       sum((["--scan-root", _quote(root)] for root in roots), []))
    return f"""[Unit]
Description=LIONS Sentinel 24/7 — local read-only endpoint protection
After=default.target

[Service]
Type=simple
ExecStart={command}
Restart=always
RestartSec=10
StartLimitIntervalSec=0
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=read-only
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictSUIDSGID=true
ReadWritePaths={_quote(state_dir)}

[Install]
WantedBy=default.target
"""

def _systemctl(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(["systemctl", "--user", *args], check=False,
                          text=True, capture_output=True, timeout=30)

def install(args: argparse.Namespace) -> int:
    if not shutil.which("systemctl"):
        raise RuntimeError("systemctl não encontrado; necessário systemd --user.")
    for root in args.scan_root:
        if not root.exists() or root.is_symlink(): raise ValueError(f"Raiz inválida/simbólica: {root}")
    script = str(Path(__file__).resolve().parent / "aurion_sentinel_247.py")
    state = str(Path.home()/".local"/"state"/"lions-sentinel")
    unit_dir = Path.home()/".config"/"systemd"/"user"
    unit_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    Path(state).mkdir(mode=0o700, parents=True, exist_ok=True)
    unit = unit_dir / UNIT_NAME
    unit.write_text(build_unit(sys.executable, script, state,
                               [str(p.resolve()) for p in args.scan_root],
                               args.interval, args.scan_every), encoding="utf-8")
    unit.chmod(0o600)
    reload = _systemctl("daemon-reload")
    if reload.returncode: raise RuntimeError(reload.stderr.strip() or "daemon-reload falhou.")
    start = _systemctl("enable", "--now", UNIT_NAME)
    if start.returncode: raise RuntimeError(start.stderr.strip() or "Não foi possível iniciar o serviço.")
    print("LIONS Sentinel 24/7 instalado e iniciado no escopo do usuário.")
    print("Estado: systemctl --user status lions-sentinel-247.service")
    print("Logs: journalctl --user -u lions-sentinel-247.service -f")
    print("Relatórios: " + state + "/sentinel-247.jsonl")
    print("Sem root, sem bloqueio automático e sem envio de telemetria.")
    print("O serviço acompanha a sessão; linger após logout é uma opção administrativa separada.")
    return 0

def uninstall() -> int:
    _systemctl("disable", "--now", UNIT_NAME)
    unit = Path.home()/".config"/"systemd"/"user"/UNIT_NAME
    try: unit.unlink()
    except FileNotFoundError: pass
    _systemctl("daemon-reload")
    print("Serviço removido; relatórios locais preservados.")
    return 0

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Instalador LIONS Sentinel 24/7.")
    sub = parser.add_subparsers(dest="action", required=True)
    setup = sub.add_parser("install")
    setup.add_argument("--interval", type=int, default=60)
    setup.add_argument("--scan-every", type=int, default=21600)
    setup.add_argument("--scan-root", action="append", type=Path, default=[])
    sub.add_parser("uninstall")
    sub.add_parser("status")
    args = parser.parse_args(argv)
    try:
        if args.action == "install":
            if not 10 <= args.interval <= 3600: parser.error("--interval entre 10 e 3600.")
            if not 3600 <= args.scan_every <= 604800: parser.error("--scan-every entre 3600 e 604800.")
            return install(args)
        if args.action == "uninstall": return uninstall()
        result = _systemctl("status", UNIT_NAME, "--no-pager")
        print(result.stdout or result.stderr)
        return result.returncode
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        parser.exit(2, f"Operação não concluída: {type(exc).__name__}: {exc}\n")

if __name__ == "__main__":
    raise SystemExit(main())
