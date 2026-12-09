#!/usr/bin/env bash
# ------------------------------------------------------------------------------
# install-schedule.sh - Instalador/desinstalador de tarea diaria para SecDash
# Compatible con Bash >= 3.2 en Windows (Task Scheduler), macOS (LaunchAgents)
# y Linux (systemd --user).
#
# Uso:
#   install-schedule.sh [--time HH:MM] [--dry-run]
#   install-schedule.sh --uninstall [--dry-run]
# ------------------------------------------------------------------------------
set -u

export MSYS_NO_PATHCONV=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUN_ALL="$SCRIPT_DIR/run-all.sh"
SECDASH_HOME="${SECDASH_HOME:-$HOME/.secdash}"
CONFIG_FILE="$SECDASH_HOME/config"

SCHEDULE_TIME="09:00"
BASH_PATH="C:/Program Files/Git/bin/bash.exe"
UNINSTALL="no"
DRY_RUN="no"
CLI_TIME=""

usage() {
  cat <<'EOF'
Uso: install-schedule.sh [opciones]

Opciones:
  --time HH:MM    Hora diaria en formato 24h (por defecto: SCHEDULE_TIME o 09:00)
  --uninstall     Elimina la tarea programada existente del sistema
  --dry-run       Muestra la configuración generada sin aplicarla en el sistema
  -h, --help      Muestra esta ayuda
EOF
}

die() {
  echo "ERROR: $*" >&2
  exit 2
}

if [ -f "$CONFIG_FILE" ]; then
  eval "$(tr -d '\r' < "$CONFIG_FILE")" || die "No se pudo leer $CONFIG_FILE"
fi

while [ $# -gt 0 ]; do
  case "$1" in
    --time)
      [ $# -ge 2 ] || die "La opción --time requiere formato HH:MM."
      CLI_TIME="$2"
      shift 2
      ;;
    --uninstall)
      UNINSTALL="yes"
      shift
      ;;
    --dry-run)
      DRY_RUN="yes"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "Opción desconocida: $1 (usa --help)"
      ;;
  esac
done

[ -n "$CLI_TIME" ] && SCHEDULE_TIME="$CLI_TIME"

case "$SCHEDULE_TIME" in
  [01][0-9]:[0-5][0-9]|2[0-3]:[0-5][0-9]) ;;
  *) die "Hora inválida '$SCHEDULE_TIME'. Usa formato 24h HH:MM (ej. 09:00 o 14:30)." ;;
esac

TIME_HH="${SCHEDULE_TIME%:*}"
TIME_MM="${SCHEDULE_TIME#*:}"
INT_HH="${TIME_HH#0}"; [ -n "$INT_HH" ] || INT_HH="0"
INT_MM="${TIME_MM#0}"; [ -n "$INT_MM" ] || INT_MM="0"

OS_NAME="$(uname -s)"

install_windows() {
  command -v powershell.exe >/dev/null 2>&1 || die "powershell.exe no está disponible."
  local bash_win run_all_posix log_posix ps_script
  if command -v cygpath >/dev/null 2>&1; then
    bash_win="$(cygpath -w "$BASH_PATH" 2>/dev/null || printf '%s' 'C:\Program Files\Git\bin\bash.exe')"
    run_all_posix="$(cygpath -m "$RUN_ALL")"
    log_posix="$(cygpath -m "$SECDASH_HOME/scheduler.log")"
  else
    bash_win='C:\Program Files\Git\bin\bash.exe'
    run_all_posix="$RUN_ALL"
    log_posix="$SECDASH_HOME/scheduler.log"
  fi

  ps_script="\$ErrorActionPreference = 'Stop'
\$bash = '$bash_win'
\$arg = '-lc \"''$run_all_posix'' >> ''$log_posix'' 2>&1\"'
\$action = New-ScheduledTaskAction -Execute \$bash -Argument \$arg
\$trigger = New-ScheduledTaskTrigger -Daily -At '$SCHEDULE_TIME'
\$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 4)
Register-ScheduledTask -TaskName 'SecDash daily scan' -Action \$action -Trigger \$trigger -Settings \$settings -Force | Out-Null
Write-Output 'Tarea programada registrada: SecDash daily scan ($SCHEDULE_TIME)'"

  if [ "$DRY_RUN" = "yes" ]; then
    echo "=== [DRY-RUN] PowerShell Script (Windows Task Scheduler) ==="
    printf '%s\n' "$ps_script"
    return 0
  fi

  mkdir -p "$SECDASH_HOME"
  powershell.exe -NoProfile -NonInteractive -Command "$ps_script"
  echo "Para probarla manualmente en PowerShell:"
  echo "  Start-ScheduledTask -TaskName \"SecDash daily scan\""
}

uninstall_windows() {
  local ps_script
  ps_script="if (Get-ScheduledTask -TaskName 'SecDash daily scan' -ErrorAction SilentlyContinue) {
  Unregister-ScheduledTask -TaskName 'SecDash daily scan' -Confirm:\$false
  Write-Output 'Tarea eliminada: SecDash daily scan'
} else {
  Write-Output 'La tarea SecDash daily scan no estaba registrada.'
}"
  if [ "$DRY_RUN" = "yes" ]; then
    echo "=== [DRY-RUN] PowerShell Uninstall ==="
    printf '%s\n' "$ps_script"
    return 0
  fi
  powershell.exe -NoProfile -NonInteractive -Command "$ps_script"
}

install_macos() {
  local plist_dir="$HOME/Library/LaunchAgents"
  local plist_file="$plist_dir/com.secdash.daily.plist"
  local content
  content="<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">
<plist version=\"1.0\">
<dict>
  <key>Label</key>
  <string>com.secdash.daily</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/bash</string>
    <string>-lc</string>
    <string>\"$RUN_ALL\" &gt;&gt; \"$SECDASH_HOME/scheduler.log\" 2&gt;&amp;1</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key>
    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:$HOME/.local/bin</string>
    <key>SECDASH_HOME</key>
    <string>$SECDASH_HOME</string>
  </dict>
  <key>StartCalendarInterval</key>
  <dict>
    <key>Hour</key>
    <integer>$INT_HH</integer>
    <key>Minute</key>
    <integer>$INT_MM</integer>
  </dict>
</dict>
</plist>"

  if [ "$DRY_RUN" = "yes" ]; then
    echo "=== [DRY-RUN] $plist_file ==="
    printf '%s\n' "$content"
    return 0
  fi

  mkdir -p "$plist_dir" "$SECDASH_HOME"
  printf '%s\n' "$content" > "$plist_file"
  launchctl bootout "gui/$(id -u)" "$plist_file" >/dev/null 2>&1 || true
  launchctl bootstrap "gui/$(id -u)" "$plist_file"
  echo "LaunchAgent activado en $plist_file ($SCHEDULE_TIME)."
  echo "Para probarlo manualmente: launchctl kickstart -k gui/$(id -u)/com.secdash.daily"
}

uninstall_macos() {
  local plist_file="$HOME/Library/LaunchAgents/com.secdash.daily.plist"
  if [ "$DRY_RUN" = "yes" ]; then
    echo "=== [DRY-RUN] Desinstalar $plist_file ==="
    return 0
  fi
  launchctl bootout "gui/$(id -u)" "$plist_file" >/dev/null 2>&1 || true
  rm -f "$plist_file"
  echo "LaunchAgent eliminado: com.secdash.daily"
}

install_linux() {
  local unit_dir="$HOME/.config/systemd/user"
  local svc_file="$unit_dir/secdash.service"
  local tmr_file="$unit_dir/secdash.timer"
  local svc_content tmr_content

  svc_content="[Unit]
Description=SecDash daily security scan

[Service]
Type=oneshot
Environment=SECDASH_HOME=$SECDASH_HOME
ExecStart=/bin/bash -lc '\"$RUN_ALL\" >> \"$SECDASH_HOME/scheduler.log\" 2>&1'"

  tmr_content="[Unit]
Description=Run SecDash daily at $SCHEDULE_TIME

[Timer]
OnCalendar=*-*-* ${SCHEDULE_TIME}:00
Persistent=true
RandomizedDelaySec=10m

[Install]
WantedBy=timers.target"

  if [ "$DRY_RUN" = "yes" ]; then
    echo "=== [DRY-RUN] $svc_file ==="
    printf '%s\n\n' "$svc_content"
    echo "=== [DRY-RUN] $tmr_file ==="
    printf '%s\n' "$tmr_content"
    return 0
  fi

  mkdir -p "$unit_dir" "$SECDASH_HOME"
  printf '%s\n' "$svc_content" > "$svc_file"
  printf '%s\n' "$tmr_content" > "$tmr_file"
  systemctl --user daemon-reload
  systemctl --user enable --now secdash.timer
  echo "Timer systemd activado: secdash.timer ($SCHEDULE_TIME)."
  echo "Para probarlo manualmente: systemctl --user start secdash.service"
}

uninstall_linux() {
  local unit_dir="$HOME/.config/systemd/user"
  if [ "$DRY_RUN" = "yes" ]; then
    echo "=== [DRY-RUN] Desinstalar secdash.timer y secdash.service ==="
    return 0
  fi
  systemctl --user disable --now secdash.timer >/dev/null 2>&1 || true
  rm -f "$unit_dir/secdash.timer" "$unit_dir/secdash.service"
  systemctl --user daemon-reload >/dev/null 2>&1 || true
  echo "Timer systemd eliminado: secdash.timer"
}

case "$OS_NAME" in
  MINGW*|MSYS*|CYGWIN*)
    if [ "$UNINSTALL" = "yes" ]; then uninstall_windows; else install_windows; fi
    ;;
  Darwin)
    if [ "$UNINSTALL" = "yes" ]; then uninstall_macos; else install_macos; fi
    ;;
  Linux)
    if [ "$UNINSTALL" = "yes" ]; then uninstall_linux; else install_linux; fi
    ;;
  *)
    die "Sistema operativo no soportado para programación automática: $OS_NAME"
    ;;
esac
