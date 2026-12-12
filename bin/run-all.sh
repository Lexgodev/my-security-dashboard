#!/usr/bin/env bash
# ------------------------------------------------------------------------------
# run-all.sh - Orquestador diario multi-repositorio para SecDash
# Compatible con Bash >= 3.2 (Git Bash en Windows, macOS y Linux).
#
# Uso:
#   run-all.sh [--root DIR]... [--only REPO_PATH] [--no-pull] [--no-notify] [--dry-run]
#
# Códigos de salida:
#   0 : Ejecución completada sin errores de herramientas
#   1 : Al menos un repositorio falló, quedó parcial o alcanzó timeout
#   2 : Falta un prerrequisito (git/docker/find) o configuración inválida
#   3 : Ejecución bloqueada porque ya hay otro escaneo en curso (run.lock)
# ------------------------------------------------------------------------------
set -u

export MSYS_NO_PATHCONV=1

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
SCAN_SCRIPT="$SCRIPT_DIR/security-scan.sh"
SECDASH_HOME="${SECDASH_HOME:-$HOME/.secdash}"
CONFIG_FILE="$SECDASH_HOME/config"
SCANIGNORE_FILE="$SECDASH_HOME/scanignore"
LOCK_DIR="$SECDASH_HOME/run.lock"

# --- Valores por defecto (sobrescritos por ~/.secdash/config) -----------------
SCAN_ROOTS=("$HOME/repos")
MAX_DEPTH=3
SCAN_TIMEOUT="30m"
DOCKER_WAIT=180
KEEP_ANALYSIS_PER_REPO=10
KEEP_RUNS=90
NOTIFY="yes"

TRIVY_IMAGE="${TRIVY_IMAGE:-aquasec/trivy:latest}"
GITLEAKS_IMAGE="${GITLEAKS_IMAGE:-zricethezav/gitleaks:latest}"
SEMGREP_IMAGE="${SEMGREP_IMAGE:-semgrep/semgrep:latest}"
OSV_IMAGE="${OSV_IMAGE:-ghcr.io/google/osv-scanner:latest}"
HADOLINT_IMAGE="${HADOLINT_IMAGE:-hadolint/hadolint:latest}"
NODE_IMAGE="${NODE_IMAGE:-node:alpine}"
COMPOSER_IMAGE="${COMPOSER_IMAGE:-composer:latest}"
MAX_AUDIT_DIRS="${MAX_AUDIT_DIRS:-50}"
CHECK_TOOL_UPDATES="${CHECK_TOOL_UPDATES:-yes}"
AUTO_PULL_IMAGES="${AUTO_PULL_IMAGES:-no}"

# --- Opciones de línea de comandos --------------------------------------------
CLI_ROOTS=()
ONLY_REPO=""
SELECTED_TOOLS="${SECURITY_SCAN_TOOLS:-all}"
DO_PULL="yes"
DO_NOTIFY="yes"
DRY_RUN="no"

usage() {
  cat <<'EOF'
Uso: run-all.sh [opciones]

Opciones:
  --root DIR      Carpeta raíz donde buscar repositorios (repetible)
  --only PATH     Escanear únicamente este repositorio (genera corrida 'partial')
  --tools LISTA   Herramientas a ejecutar separadas por coma (ej. gitleaks,trivy)
                  Válidas: trivy, gitleaks, semgrep, npm-audit, composer-audit,
                           osv-scanner, hadolint (o 'all')
  --all-tools     Ejecutar todas las herramientas aplicables (por defecto)
  --no-pull       Omitir 'docker pull' de las imágenes al inicio
  --no-notify     No mostrar notificación del sistema al finalizar
  --dry-run       Listar los repositorios detectados/omitidos sin ejecutar nada
  -h, --help      Mostrar esta ayuda
EOF
}

die_config() {
  echo "ERROR: $*" >&2
  exit 2
}

log_run() {
  local msg
  msg="$(date '+%F %T') $*"
  echo "$msg"
  if [ -n "${RUN_LOG:-}" ]; then
    printf '%s\n' "$msg" >> "$RUN_LOG"
  fi
}

host_path() {
  local p="${1:-}"
  [ -n "$p" ] || { printf ''; return 0; }
  if command -v cygpath >/dev/null 2>&1; then
    cygpath -m "$p" 2>/dev/null || printf '%s' "$p"
  else
    printf '%s' "$p"
  fi
}

strip_trailing_slash() {
  local p="$1"
  case "$p" in
    /) printf '/' ;;
    [A-Za-z]:/) printf '%s' "$p" ;;
    */) printf '%s' "${p%/}" ;;
    *) printf '%s' "$p" ;;
  esac
}

load_config() {
  if [ -f "$CONFIG_FILE" ]; then
    # Elimina retornos de carro CRLF (\r) antes de evaluar en Bash
    eval "$(tr -d '\r' < "$CONFIG_FILE")" || die_config "No se pudo cargar $CONFIG_FILE"
  fi
}

notify() {
  local title="$1"
  local message="$2"
  [ "$NOTIFY" = "yes" ] || return 0
  [ "$DO_NOTIFY" = "yes" ] || return 0
  # Sanitizar comillas simples y dobles para evitar errores en AppleScript / PowerShell
  local clean_title clean_msg
  clean_title="$(printf '%s' "$title" | tr -d "'\"\`")"
  clean_msg="$(printf '%s' "$message" | tr -d "'\"\`")"
  case "$(uname -s)" in
    Darwin)
      osascript -e "display notification \"$clean_msg\" with title \"$clean_title\"" >/dev/null 2>&1 || true
      ;;
    Linux)
      if command -v notify-send >/dev/null 2>&1; then
        notify-send "$clean_title" "$clean_msg" >/dev/null 2>&1 || true
      fi
      ;;
    MINGW*|MSYS*|CYGWIN*)
      if command -v powershell.exe >/dev/null 2>&1; then
        powershell.exe -NoProfile -NonInteractive -Command \
          "if (Get-Module -ListAvailable BurntToast) { New-BurntToastNotification -Text '$clean_title', '$clean_msg' }" \
          >/dev/null 2>&1 || true
      fi
      ;;
  esac
}

ensure_docker() {
  docker info >/dev/null 2>&1 && return 0
  log_run "Docker no responde; intentando iniciar Docker Desktop..."
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
      if [ -x "/c/Program Files/Docker/Docker/Docker Desktop.exe" ]; then
        "/c/Program Files/Docker/Docker/Docker Desktop.exe" >/dev/null 2>&1 &
      fi
      ;;
    Darwin)
      open -a Docker >/dev/null 2>&1 || true
      ;;
  esac
  local waited=0
  while [ "$waited" -lt "$DOCKER_WAIT" ]; do
    sleep 5
    waited=$((waited + 5))
    if docker info >/dev/null 2>&1; then
      log_run "Docker disponible tras ${waited}s."
      return 0
    fi
  done
  notify "SecDash" "Docker no disponible, escaneo cancelado"
  die_config "El demonio de Docker no respondió después de ${DOCKER_WAIT}s."
}

is_lock_owner_alive() {
  local pid="" winpid=""
  [ -f "$LOCK_DIR/pid" ] && pid="$(tr -d '\r\n' < "$LOCK_DIR/pid" 2>/dev/null || true)"
  [ -f "$LOCK_DIR/winpid" ] && winpid="$(tr -d '\r\n' < "$LOCK_DIR/winpid" 2>/dev/null || true)"

  if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
    return 0
  fi
  case "$(uname -s)" in
    MINGW*|MSYS*|CYGWIN*)
      if [ -n "$winpid" ] && command -v tasklist.exe >/dev/null 2>&1; then
        if tasklist.exe /FI "PID eq $winpid" /NH 2>/dev/null | grep -q " $winpid "; then
          return 0
        fi
      fi
      ;;
  esac
  return 1
}

kill_scan_containers() {
  [ -n "${RUN_ID:-}" ] || return 0
  docker ps -q --filter "label=secdash.run=$RUN_ID" 2>/dev/null | while IFS= read -r cid; do
    [ -n "$cid" ] && docker kill "$cid" >/dev/null 2>&1 || true
  done
}

cleanup_on_exit() {
  kill_scan_containers
  rm -rf "$LOCK_DIR"
}

acquire_lock() {
  mkdir -p "$SECDASH_HOME" || die_config "No se pudo crear $SECDASH_HOME"
  if mkdir "$LOCK_DIR" 2>/dev/null; then
    printf '%s\n' "$$" > "$LOCK_DIR/pid"
    if [ -r "/proc/$$/winpid" ]; then
      tr -d '\r\n' < "/proc/$$/winpid" > "$LOCK_DIR/winpid" 2>/dev/null || true
      printf '\n' >> "$LOCK_DIR/winpid"
    fi
    date '+%Y-%m-%dT%H:%M:%S%z' > "$LOCK_DIR/started_at"
    trap 'cleanup_on_exit' EXIT
    trap 'exit 130' INT TERM
    return 0
  fi

  if is_lock_owner_alive; then
    local owner
    owner="$(tr -d '\r\n' < "$LOCK_DIR/pid" 2>/dev/null || echo '?')"
    echo "ERROR: Escaneo en curso (bloqueado por PID $owner en $LOCK_DIR)." >&2
    exit 3
  fi

  echo "AVISO: Recuperando bloqueo huérfano en $LOCK_DIR..." >&2
  rm -rf "$LOCK_DIR"
  acquire_lock
}

selected_tool_enabled() {
  local norm
  norm="$(printf '%s' "$SELECTED_TOOLS" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
  if [ -z "$norm" ] || [ "$norm" = "all" ]; then
    return 0
  fi
  case ",$norm," in
    *,"$1",*) return 0 ;;
    *) return 1 ;;
  esac
}

pull_images() {
  local img digest imgs=("$NODE_IMAGE")
  selected_tool_enabled "trivy" && imgs+=("$TRIVY_IMAGE")
  selected_tool_enabled "gitleaks" && imgs+=("$GITLEAKS_IMAGE")
  selected_tool_enabled "semgrep" && imgs+=("$SEMGREP_IMAGE")
  selected_tool_enabled "osv-scanner" && imgs+=("$OSV_IMAGE")
  selected_tool_enabled "hadolint" && imgs+=("$HADOLINT_IMAGE")
  selected_tool_enabled "composer-audit" && imgs+=("$COMPOSER_IMAGE")
  : > "$RUN_DIR/images.txt"
  for img in "${imgs[@]}"; do
    if [ "$DO_PULL" = "yes" ]; then
      log_run "Actualizando imagen Docker: $img"
      if ! docker pull "$img" >> "$RUN_LOG" 2>&1; then
        log_run "  AVISO: falló 'docker pull $img'; se usará la imagen en caché local si existe."
      fi
    fi
    digest="$(docker image inspect --format '{{if .RepoDigests}}{{index .RepoDigests 0}}{{else}}{{.Id}}{{end}}' "$img" 2>/dev/null || echo 'unavailable')"
    printf '%s\t%s\n' "$img" "$digest" >> "$RUN_DIR/images.txt"
  done
}

discover_repos_in_root() {
  local root="$1"
  [ -d "$root" ] || return 0
  find "$root" -maxdepth "$MAX_DEPTH" \
    \( -name node_modules -o -name .venv -o -name venv -o -name analysis -o -name vendor -o -name dist -o -name build \) -prune \
    -o -name .git -print -prune 2>/dev/null | while IFS= read -r git_entry; do
      [ -n "$git_entry" ] || continue
      local candidate top superproj
      candidate="$(dirname "$git_entry")"
      top="$(git -C "$candidate" rev-parse --show-toplevel 2>/dev/null)" || continue
      # Ignorar submódulos (tienen superproyecto padre), pero permitir worktrees
      superproj="$(git -C "$candidate" rev-parse --show-superproject-working-tree 2>/dev/null || true)"
      [ -n "$superproj" ] && continue
      printf '%s\n' "$(strip_trailing_slash "$(host_path "$top")")"
    done | sort -u
}

compute_rel_path() {
  local repo_norm="$1"
  local num_roots="${#ACTIVE_ROOTS[@]}"
  local r r_norm rel=""

  if [ "$num_roots" -gt 0 ]; then
    for r in "${ACTIVE_ROOTS[@]}"; do
      r_norm="$(strip_trailing_slash "$(host_path "$r")")"
      if [ "$repo_norm" = "$r_norm" ]; then
        rel="$(basename "$repo_norm")"
        break
      elif [ "${repo_norm#${r_norm}/}" != "$repo_norm" ]; then
        rel="${repo_norm#${r_norm}/}"
        if [ "$num_roots" -gt 1 ]; then
          rel="$(basename "$r_norm")/$rel"
        fi
        break
      fi
    done
  fi

  [ -n "$rel" ] || rel="$(basename "$repo_norm")"
  printf '%s' "$rel"
}

make_repo_id() {
  local rel="$1"
  local replaced
  replaced="${rel//\//__}"
  printf '%s' "$replaced" | tr -c 'A-Za-z0-9._\n-' '_'
}

is_ignored() {
  local rel="$1"
  [ -f "$SCANIGNORE_FILE" ] || return 1
  local pat
  while IFS= read -r pat || [ -n "$pat" ]; do
    pat="${pat%$'\r'}"
    case "$pat" in
      ''|\#*) continue ;;
    esac
    # Comparación con patrón glob nativa en Bash >= 3.2 (sin comillas en el lado derecho)
    if [[ "$rel" == $pat ]] || [[ "$(basename "$rel")" == $pat ]]; then
      return 0
    fi
  done < "$SCANIGNORE_FILE"
  return 1
}

with_timeout() {
  local duration="$1"
  shift
  if command -v timeout >/dev/null 2>&1; then
    timeout --kill-after=30s "$duration" "$@"
  elif command -v gtimeout >/dev/null 2>&1; then
    gtimeout --kill-after=30s "$duration" "$@"
  else
    "$@"
  fi
}

cleanup_repo_analysis() {
  local repo="$1"
  [ -d "$repo/analysis" ] || return 0
  [ "$KEEP_ANALYSIS_PER_REPO" -gt 0 ] 2>/dev/null || return 0

  local d ts
  for d in "$repo"/analysis/*_????????-??????; do
    [ -d "$d" ] || continue
    [ -f "$d/summary.md" ] || [ -f "$d/summary.json" ] || continue
    ts="${d##*_}"
    printf '%s %s\n' "$ts" "$d"
  done | sort -r | tail -n +"$((KEEP_ANALYSIS_PER_REPO + 1))" | cut -d' ' -f2- | while IFS= read -r old_dir; do
    [ -n "$old_dir" ] && rm -rf "$old_dir"
  done
}

cleanup_old_runs() {
  [ -d "$SECDASH_HOME/runs" ] || return 0
  [ "$KEEP_RUNS" -gt 0 ] 2>/dev/null || return 0
  local keep_full=""
  [ -f "$SECDASH_HOME/latest-full" ] && keep_full="$(tr -d '\r\n' < "$SECDASH_HOME/latest-full" 2>/dev/null || true)"

  local d base
  for d in "$SECDASH_HOME"/runs/????????-??????; do
    [ -d "$d" ] || continue
    base="$(basename "$d")"
    printf '%s\n' "$base"
  done | sort -r | tail -n +"$((KEEP_RUNS + 1))" | while IFS= read -r old_id; do
    [ -n "$old_id" ] || continue
    [ "$old_id" = "$RUN_ID" ] && continue
    [ "$old_id" = "$keep_full" ] && continue
    rm -rf "$SECDASH_HOME/runs/$old_id"
  done
}

scan_repo() {
  local repo="$1"
  local rel="$2"
  local id name log_rel result_file start_sec rc duration status out_raw out_norm

  id="$(make_repo_id "$rel")"
  name="$(basename "$repo")"
  log_rel="repos/$id.log"
  result_file="$RUN_DIR/tmp/$id.out"
  rm -f "$result_file"

  log_run "Escaneando [$name] ($rel)..."
  start_sec=$SECONDS

  (
    cd "$repo" && \
    TRIVY_IMAGE="$TRIVY_IMAGE" \
    GITLEAKS_IMAGE="$GITLEAKS_IMAGE" \
    SEMGREP_IMAGE="$SEMGREP_IMAGE" \
    OSV_IMAGE="$OSV_IMAGE" \
    HADOLINT_IMAGE="$HADOLINT_IMAGE" \
    NODE_IMAGE="$NODE_IMAGE" \
    COMPOSER_IMAGE="$COMPOSER_IMAGE" \
    MAX_AUDIT_DIRS="$MAX_AUDIT_DIRS" \
    CHECK_TOOL_UPDATES="$CHECK_TOOL_UPDATES" \
    AUTO_PULL_IMAGES="$AUTO_PULL_IMAGES" \
    SECURITY_SCAN_IMAGES_PULLED="$([ "$DO_PULL" = "yes" ] && printf '1' || printf '0')" \
    SECURITY_SCAN_TOOLS="$SELECTED_TOOLS" \
    SECURITY_SCAN_RESULT_FILE="$result_file" \
    SECURITY_SCAN_RUN_ID="$RUN_ID" \
    with_timeout "$SCAN_TIMEOUT" bash "$SCAN_SCRIPT"
  ) > "$RUN_DIR/$log_rel" 2>&1
  rc=$?
  duration=$((SECONDS - start_sec))

  out_raw=""
  if [ -f "$result_file" ]; then
    out_raw="$(tr -d '\r\n' < "$result_file" 2>/dev/null || true)"
  fi
  out_norm="$(host_path "$out_raw")"

  case "$rc" in
    0)
      status="ok"
      ;;
    124|137)
      status="timeout"
      ANY_FAILED=1
      kill_scan_containers
      log_run "  TIMEOUT (${SCAN_TIMEOUT}) en $name; contenedores detenidos."
      ;;
    *)
      ANY_FAILED=1
      if [ -n "$out_raw" ] && { [ -f "$out_raw/summary.json" ] || [ -f "$out_raw/summary.md" ]; }; then
        status="partial"
        log_run "  PARCIAL (exit $rc) en $name; ver $log_rel"
      else
        status="failed"
        log_run "  FALLÓ (exit $rc) en $name; ver $log_rel"
      fi
      ;;
  esac

  printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
    "$id" "$name" "$rel" "$(host_path "$repo")" "$status" "$rc" "$duration" "$out_norm" "$log_rel" \
    >> "$RUN_DIR/run.tsv"

  cleanup_repo_analysis "$repo"
}

write_pointer_atomic() {
  local target="$1"
  local value="$2"
  local tmp="${target}.tmp.$$"
  printf '%s\n' "$value" > "$tmp" && mv -f "$tmp" "$target"
}

invoke_collect() {
  local summary_line="" home_norm dash_norm src_norm venv_secdash=""
  home_norm="$(host_path "$SECDASH_HOME")"
  dash_norm="$(host_path "$PROJECT_ROOT/dashboard")"
  src_norm="$(host_path "$PROJECT_ROOT/dashboard/src")"

  if [ -x "$PROJECT_ROOT/dashboard/.venv/Scripts/secdash.exe" ]; then
    venv_secdash="$PROJECT_ROOT/dashboard/.venv/Scripts/secdash.exe"
  elif [ -x "$PROJECT_ROOT/dashboard/.venv/bin/secdash" ]; then
    venv_secdash="$PROJECT_ROOT/dashboard/.venv/bin/secdash"
  fi

  if command -v secdash >/dev/null 2>&1; then
    summary_line="$(SECDASH_HOME="$home_norm" PYTHONIOENCODING=utf-8 secdash collect --run "$RUN_ID" --kind "$KIND" 2>>"$RUN_LOG")" || summary_line=""
  elif [ -n "$venv_secdash" ]; then
    summary_line="$(SECDASH_HOME="$home_norm" PYTHONIOENCODING=utf-8 "$venv_secdash" collect --run "$RUN_ID" --kind "$KIND" 2>>"$RUN_LOG")" || summary_line=""
  elif command -v uv >/dev/null 2>&1; then
    summary_line="$(SECDASH_HOME="$home_norm" PYTHONIOENCODING=utf-8 uv run --quiet --project "$dash_norm" secdash collect --run "$RUN_ID" --kind "$KIND" 2>>"$RUN_LOG")" || summary_line=""
  elif command -v python3 >/dev/null 2>&1; then
    summary_line="$(SECDASH_HOME="$home_norm" PYTHONIOENCODING=utf-8 PYTHONPATH="$src_norm" python3 -m secdash collect --run "$RUN_ID" --kind "$KIND" 2>>"$RUN_LOG")" || summary_line=""
  elif command -v python >/dev/null 2>&1; then
    summary_line="$(SECDASH_HOME="$home_norm" PYTHONIOENCODING=utf-8 PYTHONPATH="$src_norm" python -m secdash collect --run "$RUN_ID" --kind "$KIND" 2>>"$RUN_LOG")" || summary_line=""
  fi

  summary_line="${summary_line%$'\r'}"

  if [ -z "$summary_line" ]; then
    summary_line="Escaneo finalizado (collect falló o pendiente: ver run.log)"
    log_run "AVISO: $summary_line"
  else
    log_run "Resumen: $summary_line"
  fi
  SUMMARY_LINE="$summary_line"
}

# --- 1) Parseo de argumentos ---------------------------------------------------
while [ $# -gt 0 ]; do
  case "$1" in
    --root)
      [ $# -ge 2 ] || die_config "La opción --root requiere un directorio."
      CLI_ROOTS+=("$2")
      shift 2
      ;;
    --only)
      [ $# -ge 2 ] || die_config "La opción --only requiere la ruta de un repositorio."
      ONLY_REPO="$2"
      shift 2
      ;;
    --tools)
      [ $# -ge 2 ] || die_config "La opción --tools requiere una lista de herramientas."
      SELECTED_TOOLS="$2"
      shift 2
      ;;
    --tools=*)
      SELECTED_TOOLS="${1#*=}"
      shift
      ;;
    --all-tools)
      SELECTED_TOOLS="all"
      shift
      ;;
    --no-pull)
      DO_PULL="no"
      shift
      ;;
    --no-notify)
      DO_NOTIFY="no"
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
      die_config "Opción desconocida: $1 (usa --help)"
      ;;
  esac
done

# --- 2) Configuración y prerrequisitos básicos ---------------------------------
[ -f "$SCAN_SCRIPT" ] || die_config "No se encontró $SCAN_SCRIPT"
command -v git >/dev/null 2>&1 || die_config "git no está instalado."
command -v find >/dev/null 2>&1 || die_config "find no está disponible."

load_config

ACTIVE_ROOTS=()
if [ "${#CLI_ROOTS[@]}" -gt 0 ]; then
  for r in "${CLI_ROOTS[@]}"; do ACTIVE_ROOTS+=("$r"); done
elif [ "${#SCAN_ROOTS[@]}" -gt 0 ]; then
  for r in "${SCAN_ROOTS[@]}"; do ACTIVE_ROOTS+=("$r"); done
fi

KIND="full"
REPOS_TO_PROCESS=()

if [ -n "$ONLY_REPO" ]; then
  KIND="partial"
  ONLY_TOP="$(git -C "$ONLY_REPO" rev-parse --show-toplevel 2>/dev/null)" \
    || die_config "'$ONLY_REPO' no es un repositorio Git válido."
  REPOS_TO_PROCESS+=("$(strip_trailing_slash "$(host_path "$ONLY_TOP")")")
else
  [ "${#ACTIVE_ROOTS[@]}" -gt 0 ] || die_config "No hay carpetas configuradas en SCAN_ROOTS ni se indicó --root."
  DISCOVERED_LIST="$(
    for root_dir in "${ACTIVE_ROOTS[@]}"; do
      discover_repos_in_root "$root_dir"
    done | sort -u
  )"
  if [ -n "$DISCOVERED_LIST" ]; then
    while IFS= read -r repo_line; do
      [ -n "$repo_line" ] && REPOS_TO_PROCESS+=("$repo_line")
    done <<EOF
$DISCOVERED_LIST
EOF
  fi
fi

# --- 3) Modo --dry-run (sin bloqueos, ni Docker, ni escritura) -----------------
if [ "$DRY_RUN" = "yes" ]; then
  printf '%-8s  %-28s  %-32s  %s\n' "ACCIÓN" "REPO_ID" "REL_PATH" "HOST_PATH"
  printf '%-8s  %-28s  %-32s  %s\n' "--------" "----------------------------" "--------------------------------" "---------"
  if [ "${#REPOS_TO_PROCESS[@]}" -eq 0 ]; then
    echo "(No se encontraron repositorios Git en las raíces configuradas)"
    exit 0
  fi
  for repo_item in "${REPOS_TO_PROCESS[@]}"; do
    rel_item="$(compute_rel_path "$repo_item")"
    id_item="$(make_repo_id "$rel_item")"
    if [ "$KIND" = "full" ] && is_ignored "$rel_item"; then
      printf '%-8s  %-28s  %-32s  %s\n' "SKIP" "$id_item" "$rel_item" "$repo_item"
    else
      printf '%-8s  %-28s  %-32s  %s\n' "SCAN" "$id_item" "$rel_item" "$repo_item"
    fi
  done
  exit 0
fi

# --- 4) Ejecución real: Docker, bloqueo y directorio de corrida ----------------
command -v docker >/dev/null 2>&1 || die_config "docker no está instalado."
ensure_docker
acquire_lock

RUN_ID="$(date '+%Y%m%d-%H%M%S')"
STARTED_AT_ISO="$(date '+%Y-%m-%dT%H:%M:%S%z')"
RUN_DIR="$SECDASH_HOME/runs/$RUN_ID"
RUN_LOG="$RUN_DIR/run.log"
mkdir -p "$RUN_DIR/repos" "$RUN_DIR/tmp" || die_config "No se pudo crear $RUN_DIR"

printf 'repo_id\tname\trel_path\thost_path\tstatus\texit_code\tduration_s\tout_dir\tlog\n' > "$RUN_DIR/run.tsv"
printf 'STARTED_AT=%s\nKIND=%s\n' "$STARTED_AT_ISO" "$KIND" > "$RUN_DIR/meta.env"

log_run "=== SecDash run $RUN_ID ($KIND) iniciado ==="
pull_images

ANY_FAILED=0
if [ "${#REPOS_TO_PROCESS[@]}" -gt 0 ]; then
  for repo_item in "${REPOS_TO_PROCESS[@]}"; do
    rel_item="$(compute_rel_path "$repo_item")"
    id_item="$(make_repo_id "$rel_item")"
    if [ "$KIND" = "full" ] && is_ignored "$rel_item"; then
      log_run "Omitido por scanignore: $rel_item"
      printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' \
        "$id_item" "$(basename "$repo_item")" "$rel_item" "$(host_path "$repo_item")" "skipped" "0" "0" "" "" \
        >> "$RUN_DIR/run.tsv"
    else
      scan_repo "$repo_item" "$rel_item"
    fi
  done
else
  log_run "No se encontraron repositorios para escanear."
fi

rm -rf "$RUN_DIR/tmp"
FINISHED_AT_ISO="$(date '+%Y-%m-%dT%H:%M:%S%z')"
printf 'FINISHED_AT=%s\n' "$FINISHED_AT_ISO" >> "$RUN_DIR/meta.env"

cleanup_old_runs

SUMMARY_LINE=""
invoke_collect

write_pointer_atomic "$SECDASH_HOME/latest" "$RUN_ID"
if [ "$KIND" = "full" ]; then
  write_pointer_atomic "$SECDASH_HOME/latest-full" "$RUN_ID"
fi

notify "SecDash" "$SUMMARY_LINE"
log_run "=== SecDash run $RUN_ID finalizado (exit_failed=$ANY_FAILED) ==="

[ "$ANY_FAILED" -eq 0 ] || exit 1
exit 0
