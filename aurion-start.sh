#!/usr/bin/env bash
# AURION guided launcher for Linux desktops. No sudo, installs, persistence or uploads.
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
COLLECTOR="$ROOT/aurion_cloud_bundle.py"
DASHBOARD="https://aurion-guardian.vercel.app/aurion-cloud-console.html"

if ! command -v python3 >/dev/null 2>&1; then
  printf 'Python 3 não foi encontrado. Instale Python 3.10+ pelo gerenciador oficial da sua distribuição.\n' >&2
  exit 1
fi
if ! python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)'; then
  printf 'O AURION requer Python 3.10 ou superior.\n' >&2
  exit 1
fi
if [[ ! -f "$COLLECTOR" ]]; then
  printf 'Não encontrei aurion_cloud_bundle.py. Execute este iniciador dentro da pasta do projeto.\n' >&2
  exit 1
fi

DOCS_DIR="${HOME}/Documents"
if command -v xdg-user-dir >/dev/null 2>&1; then
  DOCS_DIR="$(xdg-user-dir DOCUMENTS 2>/dev/null || printf '%s' "$DOCS_DIR")"
fi
REPORT_DIR="$DOCS_DIR/AURION-Reports"
mkdir -p -- "$REPORT_DIR"
STAMP="$(date +%Y%m%d-%H%M%S)"
REPORT="$REPORT_DIR/aurion-security-report-$STAMP.json"
suffix=1
while [[ -e "$REPORT" ]]; do
  REPORT="$REPORT_DIR/aurion-security-report-$STAMP-$suffix.json"
  suffix=$((suffix + 1))
done
LOG="$REPORT_DIR/aurion-collection-$STAMP.log"
ARGS=(--output "$REPORT")
USE_ZENITY=0
command -v zenity >/dev/null 2>&1 && USE_ZENITY=1

choose_folder() {
  local selected=""
  if [[ "$USE_ZENITY" -eq 1 ]]; then
    if zenity --question --title="AURION · Varredura de arquivos" \
      --text="Deseja examinar uma pasta escolhida por você?\n\nSem essa opção, o AURION faz somente o inventário leve do sistema." --width=420; then
      selected="$(zenity --file-selection --directory --title="Escolha uma pasta para examinar" 2>/dev/null || true)"
    fi
  else
    local answer=""
    read -r -p "Deseja examinar uma pasta específica? [s/N] " answer
    if [[ "$answer" =~ ^[sS]$ ]]; then
      read -r -p "Caminho completo da pasta: " selected
    fi
  fi
  if [[ -n "$selected" && -d "$selected" ]]; then
    ARGS+=(--root "$selected" --max-files 500)
  elif [[ -n "$selected" ]]; then
    printf 'Pasta inválida; a varredura de arquivos foi ignorada.\n'
  fi
}

choose_android() {
  if ! command -v adb >/dev/null 2>&1; then
    return
  fi
  local count=0
  count="$(adb devices 2>/dev/null | awk 'NR > 1 && $2 == "device" {n++} END {print n+0}')"
  if [[ "$count" -lt 1 ]]; then
    return
  fi
  if [[ "$USE_ZENITY" -eq 1 ]]; then
    zenity --question --title="AURION · Android" \
      --text="Foi encontrado pelo menos um Android autorizado via ADB.\n\nDeseja incluir a triagem somente leitura do sistema e da bateria?" --width=420 \
      && ARGS+=(--android) || true
  else
    local answer=""
    read -r -p "Android autorizado detectado. Incluir triagem somente leitura? [s/N] " answer
    [[ "$answer" =~ ^[sS]$ ]] && ARGS+=(--android)
  fi
}

choose_smart() {
  if ! command -v smartctl >/dev/null 2>&1; then
    return
  fi
  if [[ "$USE_ZENITY" -eq 1 ]]; then
    zenity --question --title="AURION · Saúde do disco" \
      --text="smartctl está instalado. Deseja consultar os indicadores SMART em modo leitura?\n\nAlguns discos podem exigir permissões adicionais; o AURION não usará sudo automaticamente." --width=440 \
      && ARGS+=(--smart) || true
  else
    local answer=""
    read -r -p "Consultar indicadores SMART (somente leitura)? [s/N] " answer
    [[ "$answer" =~ ^[sS]$ ]] && ARGS+=(--smart)
  fi
}

choose_folder
choose_android
choose_smart

printf 'AURION: iniciando coleta local somente leitura...\n'
if python3 "$COLLECTOR" "${ARGS[@]}" >"$LOG" 2>&1; then
  printf 'Relatório criado: %s\n' "$REPORT"
  if [[ "$USE_ZENITY" -eq 1 ]]; then
    zenity --info --title="AURION · Coleta concluída" \
      --text="Relatório local criado com sucesso.\n\nArquivo: $REPORT\n\nO relatório não foi enviado. Na central que será aberta, clique em “Importar relatório integrado” e selecione este arquivo." --width=520
  else
    printf '\nPróximo passo: abra a central e importe o arquivo JSON acima.\n'
    read -r -p "Pressione Enter para abrir a central..." _
  fi
  if command -v xdg-open >/dev/null 2>&1; then
    xdg-open "$DASHBOARD" >/dev/null 2>&1 || true
    xdg-open "$REPORT_DIR" >/dev/null 2>&1 || true
  fi
else
  printf 'A coleta encontrou um erro. Detalhes locais em: %s\n' "$LOG" >&2
  if [[ "$USE_ZENITY" -eq 1 ]]; then
    zenity --text-info --title="AURION · Erro na coleta" --filename="$LOG" --width=650 --height=420 || true
  else
    cat "$LOG" >&2
  fi
  exit 1
fi
