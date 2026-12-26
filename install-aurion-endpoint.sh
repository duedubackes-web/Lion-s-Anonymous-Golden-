#!/usr/bin/env bash
# Instala o sensor local AURION para o usuário atual, sem sudo e sem upload.
set -Eeuo pipefail
REPO="https://raw.githubusercontent.com/duedubackes-web/Lion-s-Anonymous-Golden-/main"
ROOT="${HOME}/.local/share/aurion"
UNIT_DIR="${HOME}/.config/systemd/user"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

if ! command -v python3 >/dev/null 2>&1 || ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3,10) else 1)'; then
  echo "AURION requer Python 3.10+." >&2; exit 1
fi
if ! command -v curl >/dev/null 2>&1; then
  echo "Instale curl pelo gerenciador de aplicativos do Endless OS e tente novamente." >&2; exit 1
fi
if ! command -v systemctl >/dev/null 2>&1 || ! systemctl --user show-environment >/dev/null 2>&1; then
  echo "O systemd de usuário não está disponível nesta sessão. Nenhuma alteração foi feita." >&2; exit 1
fi
mkdir -p "$TMP" "$ROOT" "$UNIT_DIR" "$ROOT/reports"
for file in aurion_endpoint_scan.py aurion_live_sensor.py; do
  curl --fail --silent --show-error --location "$REPO/$file" -o "$TMP/$file"
  python3 -m py_compile "$TMP/$file"
done
curl --fail --silent --show-error --location "$REPO/deploy/systemd/aurion-endpoint-sensor.service" -o "$TMP/aurion-endpoint-sensor.service"
install -m 0644 "$TMP/aurion_endpoint_scan.py" "$ROOT/aurion_endpoint_scan.py"
install -m 0644 "$TMP/aurion_live_sensor.py" "$ROOT/aurion_live_sensor.py"
install -m 0644 "$TMP/aurion-endpoint-sensor.service" "$UNIT_DIR/aurion-endpoint-sensor.service"
chmod 0700 "$ROOT" "$ROOT/reports"
systemctl --user daemon-reload
systemctl --user enable --now aurion-endpoint-sensor.service
sleep 2
systemctl --user --no-pager --full status aurion-endpoint-sensor.service
echo
echo "Relatório ao vivo: $ROOT/reports/latest.json"
echo "O sensor é somente leitura e mantém os dados neste computador. Não envia telemetria."
