#!/usr/bin/env bash
# ------------------------------------------------------------------------------
# security-scan.sh - Local security scan of the CURRENT repository and branch.
#
# What it does:
#   Runs security scanners against the repo where it is executed (working tree,
#   including uncommitted changes, plus the git history of the current branch)
#   and writes the results as Markdown reports plus summary.json (schema v1):
#
#     Trivy       Dependency CVEs (lockfiles) + Dockerfile / IaC misconfigurations
#     Gitleaks    Hardcoded secrets in the working tree and in the branch history
#                 (secret values are always redacted in the reports)
#     Semgrep     Static code analysis (SAST) using the "p/default" ruleset
#     npm audit   Only for Node.js projects (every package.json found in the repo,
#                 root and subfolders): vulnerable npm dependencies, with counts
#                 per severity. Each project needs its own package-lock.json (or
#                 npm-shrinkwrap.json); projects covered by an ancestor lockfile
#                 (workspaces) are reported as "covered", the rest as "skipped".
#     composer audit  Only for PHP projects (every composer.json found in the repo,
#                 root and subfolders): vulnerable Composer dependencies (Packagist
#                 advisories). Needs composer.lock; same covered/skipped rules.
#     OSV-Scanner Only when Python manifests (requirements*.txt, poetry.lock,
#                 Pipfile.lock, pdm.lock, uv.lock, pylock.toml), Composer lockfiles
#                 (composer.lock) or Node.js lockfiles exist: vulnerable dependencies checked against osv.dev,
#                 including transitive Python dependencies. No API key needed.
#     Hadolint    Only when Dockerfiles / Containerfiles exist: Dockerfile lint
#                 (insecure instructions, unpinned images/packages, bad practices).
#
#   Overlapping CVEs / GHSAs reported for the same manifest and package across
#   Trivy, OSV-Scanner, composer audit and npm audit are automatically deduplicated in
#   summary.json while keeping each tool's individual Markdown report intact.
#
# Requirements: bash, git, docker (daemon running) and internet access.
#   The scanners run from their official Docker images, so nothing else has to
#   be installed. On Windows run it from Git Bash.
#
# Usage:  bash security-scan.sh
#
# Output: <repo>/analysis/<branch>_<timestamp>/
#           summary.md      Overview: context, status and counts per tool
#           summary.json    Machine-readable report & deduplicated findings (v1)
#           trivy.md        Trivy findings
#           gitleaks.md     Gitleaks findings
#           semgrep.md      Semgrep findings
#           npm-audit.md    npm audit findings (Node.js projects only)
#           composer-audit.md  composer audit findings (PHP projects only)
#           osv-scanner.md  OSV-Scanner findings (Python / Node.js / PHP lockfiles only)
#           hadolint.md     Hadolint findings (only if Dockerfiles exist)
#           raw/            Raw JSON output and logs of every tool
#         The "analysis" folder is never versioned: the script creates
#         analysis/.gitignore with "*", so no project file has to be edited.
#
# Portable: this is a single self-contained file. Copy it to any git repository
#           and run it; nothing in here is specific to a project.
# ------------------------------------------------------------------------------
set -u

# --- Settings (override with environment variables if needed) -----------------
SCRIPT_VERSION="1.4.0"
TRIVY_IMAGE="${TRIVY_IMAGE:-aquasec/trivy:latest}"
GITLEAKS_IMAGE="${GITLEAKS_IMAGE:-zricethezav/gitleaks:latest}"
SEMGREP_IMAGE="${SEMGREP_IMAGE:-semgrep/semgrep:latest}"
OSV_IMAGE="${OSV_IMAGE:-ghcr.io/google/osv-scanner:latest}"
HADOLINT_IMAGE="${HADOLINT_IMAGE:-hadolint/hadolint:latest}"
NODE_IMAGE="${NODE_IMAGE:-node:alpine}"          # npm audit + builds the Markdown & JSON reports
COMPOSER_IMAGE="${COMPOSER_IMAGE:-composer:latest}"
MAX_AUDIT_DIRS="${MAX_AUDIT_DIRS:-50}"            # max projects audited per tool (npm / composer)
CHECK_TOOL_UPDATES="${CHECK_TOOL_UPDATES:-yes}"   # verify local Docker images against remote registry digests
AUTO_PULL_IMAGES="${AUTO_PULL_IMAGES:-no}"        # auto-pull outdated images when CHECK_TOOL_UPDATES=yes
TRIVY_CACHE_VOLUME="security-scan-trivy-cache"   # keeps the CVE database between runs
ANALYSIS_DIR_NAME="analysis"
SCAN_LABEL="secdash.run=${SECURITY_SCAN_RUN_ID:-manual}"

# Stop Git Bash (Windows) from rewriting container paths such as /src or /out
export MSYS_NO_PATHCONV=1

log() { echo "$(date '+%F %T') $*" | tee -a "${LOG_FILE:-/dev/null}"; }
die() { echo "ERROR: $*" >&2; exit 1; }

ALL_TOOLS="trivy gitleaks semgrep npm-audit composer-audit osv-scanner hadolint"
SELECTED_TOOLS_RAW="${SECURITY_SCAN_TOOLS:-all}"

usage_scan() {
  cat <<'EOF'
Usage: security-scan.sh [--tools LIST] [--all-tools] [-h|--help]

Options:
  --tools LIST    Comma-separated list of scanners to run (default: all)
                  Valid IDs: trivy, gitleaks, semgrep, npm-audit,
                             composer-audit, osv-scanner, hadolint
  --all-tools     Run all applicable scanners (default)
  -h, --help      Show this help
EOF
}

while [ $# -gt 0 ]; do
  case "$1" in
    --tools)
      [ $# -ge 2 ] || die "Option --tools requires a comma-separated list of tools."
      SELECTED_TOOLS_RAW="$2"
      shift 2
      ;;
    --tools=*)
      SELECTED_TOOLS_RAW="${1#*=}"
      shift
      ;;
    --all-tools)
      SELECTED_TOOLS_RAW="all"
      shift
      ;;
    -h|--help)
      usage_scan
      exit 0
      ;;
    *)
      die "Unknown option: $1 (use --help)"
      ;;
  esac
done

ACTIVE_TOOLS=" "
resolve_selected_tools() {
  local raw="$1" item trimmed old_ifs
  trimmed="$(printf '%s' "$raw" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')"
  if [ -z "$trimmed" ] || [ "$trimmed" = "all" ]; then
    ACTIVE_TOOLS=" $ALL_TOOLS "
    return 0
  fi
  old_ifs="$IFS"
  IFS=','
  for item in $trimmed; do
    [ -n "$item" ] || continue
    case "$item" in
      trivy|gitleaks|semgrep|npm-audit|composer-audit|osv-scanner|hadolint)
        case "$ACTIVE_TOOLS" in
          *" $item "*) ;;
          *) ACTIVE_TOOLS="${ACTIVE_TOOLS}${item} " ;;
        esac
        ;;
      *)
        IFS="$old_ifs"
        die "Unknown tool '$item'. Valid tools: trivy, gitleaks, semgrep, npm-audit, composer-audit, osv-scanner, hadolint (or 'all')."
        ;;
    esac
  done
  IFS="$old_ifs"
  [ "$ACTIVE_TOOLS" != " " ] || die "No tools selected in --tools."
}
resolve_selected_tools "$SELECTED_TOOLS_RAW"

tool_enabled() {
  case "$ACTIVE_TOOLS" in
    *" $1 "*) return 0 ;;
    *) return 1 ;;
  esac
}

# --- 1) Prerequisites ----------------------------------------------------------
# Fail early with a clear message if git or docker are missing or not running.
command -v git >/dev/null    || die "git is not installed."
command -v docker >/dev/null || die "docker is not installed."
docker info >/dev/null 2>&1  || die "the Docker daemon is not running. Start Docker Desktop and retry."

# --- 2) Context detection ------------------------------------------------------
# Everything is derived from the repository where the script runs, so the file
# can be copied to any project unchanged.
REPO_ROOT="$(git rev-parse --show-toplevel 2>/dev/null)" || die "run this script inside a git repository."
REPO_NAME="$(basename "$REPO_ROOT")"
BRANCH="$(git -C "$REPO_ROOT" branch --show-current)"
COMMIT="$(git -C "$REPO_ROOT" rev-parse --short HEAD 2>/dev/null)" || die "the repository has no commits yet."
[ -n "$BRANCH" ] || BRANCH="detached-$COMMIT"
if [ -n "$(git -C "$REPO_ROOT" status --porcelain 2>/dev/null)" ]; then DIRTY="yes"; else DIRTY="no"; fi
TIMESTAMP="$(date '+%Y%m%d-%H%M%S')"
SCANNED_AT="$(date '+%F %T')"
SCANNED_AT_ISO="$(date '+%Y-%m-%dT%H:%M:%S%z')"

# >>> project-discovery
# Lists files (paths relative to the repo root) in the working tree, including
# untracked ones, skipping VCS, dependency (node_modules, vendor), virtualenv and
# report folders. Folders such as test/, tests/, fixtures/ or examples/ are NOT
# skipped on purpose: secrets and vulnerable manifests can hide there too.
# Arguments are "find" name tests, e.g.: find_files -name '*.py' -o -name 'x'
find_files() {
  ( cd "$REPO_ROOT" && find . \( -name .git -o -name node_modules -o -name vendor -o -name .venv -o -name venv \
      -o -name __pycache__ -o -name site-packages -o -name .tox -o -path "./$ANALYSIS_DIR_NAME" \) -prune \
      -o -type f \( "$@" \) -print 2>/dev/null | sed 's|^\./||' )
}

# Joins a project directory ("." = repo root) and a file name into a repo-relative path.
join_rel() { if [ "$1" = "." ]; then printf '%s' "$2"; else printf '%s/%s' "$1" "$2"; fi; }

# classify_projects MANIFEST LOCKFILE...
# Finds every MANIFEST (package.json, composer.json) in the repo, root and
# subfolders, and prints one TSV line per project directory:
#   dir <TAB> lockfile <TAB> action <TAB> note
# action = audit   the directory has its own lockfile (lockfile = repo-relative path)
#          covered an ancestor directory with the same manifest has a lockfile
#                  (workspaces / monorepos); note = that lockfile
#          skipped no lockfile anywhere (the project is never modified or installed)
classify_projects() {
  local manifest="$1" rel dir lock lockrel anc ancfound
  shift
  while IFS= read -r rel; do
    [ -n "$rel" ] || continue
    dir="$(dirname "$rel")"
    lockrel=""
    for lock in "$@"; do
      if [ -f "$REPO_ROOT/$dir/$lock" ]; then lockrel="$lock"; break; fi
    done
    if [ -n "$lockrel" ]; then
      printf '%s\t%s\t%s\t%s\n' "$dir" "$(join_rel "$dir" "$lockrel")" "audit" "-"
      continue
    fi
    anc="$dir"; ancfound=""
    while [ "$anc" != "." ]; do
      anc="$(dirname "$anc")"
      if [ -f "$REPO_ROOT/$anc/$manifest" ]; then
        for lock in "$@"; do
          if [ -f "$REPO_ROOT/$anc/$lock" ]; then ancfound="$(join_rel "$anc" "$lock")"; break; fi
        done
        [ -n "$ancfound" ] && break
      fi
    done
    if [ -n "$ancfound" ]; then
      printf '%s\t%s\t%s\t%s\n' "$dir" "-" "covered" "$ancfound"
    else
      printf '%s\t%s\t%s\t%s\n' "$dir" "-" "skipped" "no lockfile"
    fi
  done <<EOF
$(find_files -name "$manifest" | LC_ALL=C sort)
EOF
}

# Keeps at most MAX_AUDIT_DIRS projects to audit; the rest become "skipped".
limit_audit_dirs() {
  awk -F'\t' -v max="$MAX_AUDIT_DIRS" 'BEGIN { OFS = "\t"; n = 0 }
    $3 == "audit" { n++; if (n > max) { $2 = "-"; $3 = "skipped"; $4 = "MAX_AUDIT_DIRS (" max ") exceeded" } }
    { print }'
}

# Count helpers over TSV text (always print a number).
count_projects() { if [ -n "$1" ]; then printf '%s\n' "$1" | grep -c .; else echo 0; fi; }
count_action() { if [ -n "$1" ]; then printf '%s\n' "$1" | awk -F'\t' -v a="$2" '$3 == a { n++ } END { print n + 0 }'; else echo 0; fi; }

# Node.js projects = every package.json; PHP projects = every composer.json.
IS_NODE="no"; NODE_TOTAL=0; NODE_AUDITABLE=0; NODE_PROJECTS=""
if ! command -v tool_enabled >/dev/null 2>&1 || tool_enabled "npm-audit"; then
  NODE_PROJECTS="$(classify_projects package.json package-lock.json npm-shrinkwrap.json | limit_audit_dirs)"
  NODE_TOTAL="$(count_projects "$NODE_PROJECTS")"
  NODE_AUDITABLE="$(count_action "$NODE_PROJECTS" audit)"
  if [ "$NODE_TOTAL" -gt 0 ]; then IS_NODE="yes"; fi
fi

IS_PHP="no"; PHP_TOTAL=0; PHP_AUDITABLE=0; PHP_PROJECTS=""
if ! command -v tool_enabled >/dev/null 2>&1 || tool_enabled "composer-audit"; then
  PHP_PROJECTS="$(classify_projects composer.json composer.lock | limit_audit_dirs)"
  PHP_TOTAL="$(count_projects "$PHP_PROJECTS")"
  PHP_AUDITABLE="$(count_action "$PHP_PROJECTS" audit)"
  if [ "$PHP_TOTAL" -gt 0 ]; then IS_PHP="yes"; fi
fi
# <<< project-discovery

# OSV-Scanner runs when there is something it can resolve: Python manifests,
# Composer lockfiles or Node.js lockfiles. Python/Node/PHP code without them is
# reported as skipped.
RUN_OSV="no"
if tool_enabled "osv-scanner"; then
  OSV_TARGETS="$(find_files -name 'requirements*.txt' -o -name poetry.lock -o -name Pipfile.lock -o -name pdm.lock \
    -o -name uv.lock -o -name pylock.toml -o -name 'pylock.*.toml' -o -name composer.lock \
    -o -name package-lock.json -o -name npm-shrinkwrap.json -o -name yarn.lock -o -name pnpm-lock.yaml -o -name bun.lock)"
  if [ -n "$OSV_TARGETS" ]; then
    RUN_OSV="yes"
  else
    if [ -n "$(find_files -name '*.py' -o -name pyproject.toml -o -name Pipfile -o -name setup.py -o -name setup.cfg -o -name package.json -o -name composer.json | head -n 1)" ]; then
      STATUS_OSV_DETECTED="skipped (no Python manifest/lockfile, Composer or Node.js lockfile found)"
    fi
  fi
fi

# Hadolint runs only when Dockerfiles exist (Dockerfile.dockerignore is not a Dockerfile).
DOCKERFILES=()
RUN_HADOLINT="no"
if tool_enabled "hadolint"; then
  while IFS= read -r f; do [ -n "$f" ] && DOCKERFILES+=("$f"); done <<EOF
$(find_files -name Dockerfile -o -name 'Dockerfile.*' -o -name '*.Dockerfile' -o -name '*.dockerfile' \
  -o -name Containerfile -o -name 'Containerfile.*' | grep -Eiv '\.(dockerignore|md|txt)$')
EOF
  if [ ${#DOCKERFILES[@]} -gt 0 ]; then RUN_HADOLINT="yes"; fi
fi

TOTAL_STEPS=0
tool_enabled "trivy" && TOTAL_STEPS=$((TOTAL_STEPS + 1))
tool_enabled "gitleaks" && TOTAL_STEPS=$((TOTAL_STEPS + 1))
tool_enabled "semgrep" && TOTAL_STEPS=$((TOTAL_STEPS + 1))
[ "$IS_NODE" = "yes" ] && TOTAL_STEPS=$((TOTAL_STEPS + 1))
[ "$IS_PHP" = "yes" ] && TOTAL_STEPS=$((TOTAL_STEPS + 1))
[ "$RUN_OSV" = "yes" ] && TOTAL_STEPS=$((TOTAL_STEPS + 1))
[ "$RUN_HADOLINT" = "yes" ] && TOTAL_STEPS=$((TOTAL_STEPS + 1))
STEP=0
step() { STEP=$((STEP + 1)); log "[$STEP/$TOTAL_STEPS] $*"; }

# --- 3) Output folder ----------------------------------------------------------
# One folder per run. Branch names like "feature/x" become "feature__x" so they
# are valid folder names. The "*" .gitignore keeps the whole folder unversioned.
SAFE_BRANCH="$(echo "${BRANCH//\//__}" | tr -c 'A-Za-z0-9._\n-' '_')"
ANALYSIS_ROOT="$REPO_ROOT/$ANALYSIS_DIR_NAME"
OUT_DIR="$ANALYSIS_ROOT/${SAFE_BRANCH}_${TIMESTAMP}"
RAW_DIR="$OUT_DIR/raw"
mkdir -p "$RAW_DIR"
printf '*\n' > "$ANALYSIS_ROOT/.gitignore"
LOG_FILE="$RAW_DIR/scan.log"

log "=== Security scan: $REPO_NAME @ $BRANCH ($COMMIT, uncommitted changes: $DIRTY) ==="
log "Output: $OUT_DIR"
log "The first run downloads the Docker images and the CVE database; it can take a few minutes."

# --- 3b) Tool container version & update check --------------------------------
# Compares local cached image digests against the remote OCI registry (Docker Hub
# / GHCR) using a lightweight HEAD manifest query (does not consume pull quota).
fetch_remote_image_digest() {
  command -v curl >/dev/null 2>&1 || return 1
  local ref="${1%%@*}" first rest registry repo tag last_seg token reg_host accept hdrs
  case "$ref" in
    */*)
      first="${ref%%/*}"
      rest="${ref#*/}"
      case "$first" in
        *.*|*:*|localhost) registry="$first" ;;
        *) registry="docker.io"; rest="$ref" ;;
      esac
      ;;
    *) registry="docker.io"; rest="$ref" ;;
  esac
  last_seg="${rest##*/}"
  case "$last_seg" in
    *:*) repo="${rest%:*}"; tag="${rest##*:}" ;;
    *) repo="$rest"; tag="latest" ;;
  esac
  if [ "$registry" = "docker.io" ]; then
    case "$repo" in */*) ;; *) repo="library/$repo" ;; esac
    token="$(curl -fsSL --connect-timeout 3 --max-time 5 \
      "https://auth.docker.io/token?service=registry.docker.io&scope=repository:${repo}:pull" 2>/dev/null \
      | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')"
    [ -n "$token" ] || return 1
    reg_host="registry-1.docker.io"
  elif [ "$registry" = "ghcr.io" ]; then
    token="$(curl -fsSL --connect-timeout 3 --max-time 5 \
      "https://ghcr.io/token?service=ghcr.io&scope=repository:${repo}:pull" 2>/dev/null \
      | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')"
    [ -n "$token" ] || return 1
    reg_host="ghcr.io"
  else
    token=""
    reg_host="$registry"
  fi
  accept="application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"
  if [ -n "$token" ]; then
    hdrs="$(curl -fsSI --connect-timeout 3 --max-time 5 \
      -H "Accept: $accept" -H "Authorization: Bearer $token" \
      "https://${reg_host}/v2/${repo}/manifests/${tag}" 2>/dev/null)" || return 1
  else
    hdrs="$(curl -fsSI --connect-timeout 3 --max-time 5 \
      -H "Accept: $accept" \
      "https://${reg_host}/v2/${repo}/manifests/${tag}" 2>/dev/null)" || return 1
  fi
  printf '%s\n' "$hdrs" | tr -d '\r' | awk 'tolower($1) == "docker-content-digest:" { print $2; exit }'
}

check_tool_image_updates() {
  [ "$CHECK_TOOL_UPDATES" = "yes" ] || return 0
  [ "${SECURITY_SCAN_IMAGES_PULLED:-0}" = "1" ] && return 0

  local active_imgs=("$NODE_IMAGE")
  tool_enabled "trivy" && active_imgs+=("$TRIVY_IMAGE")
  tool_enabled "gitleaks" && active_imgs+=("$GITLEAKS_IMAGE")
  tool_enabled "semgrep" && active_imgs+=("$SEMGREP_IMAGE")
  [ "$IS_PHP" = "yes" ] && [ "$PHP_AUDITABLE" -gt 0 ] && active_imgs+=("$COMPOSER_IMAGE")
  [ "$RUN_OSV" = "yes" ] && active_imgs+=("$OSV_IMAGE")
  [ "$RUN_HADOLINT" = "yes" ] && active_imgs+=("$HADOLINT_IMAGE")

  log "Checking tool container versions (${#active_imgs[@]} active images)..."
  local img local_digests local_ver remote_digest short_local short_remote outdated=0
  for img in "${active_imgs[@]}"; do
    if ! docker image inspect "$img" >/dev/null 2>&1; then
      log "  [tool] $img: not cached locally (Docker will pull latest automatically)"
      continue
    fi
    local_digests="$(docker image inspect --format '{{range .RepoDigests}}{{.}} {{end}}' "$img" 2>/dev/null || true)"
    local_ver="$(docker image inspect --format '{{index .Config.Labels "org.opencontainers.image.version"}}' "$img" 2>/dev/null || true)"
    if [ -z "$local_ver" ] || [ "$local_ver" = "<no value>" ]; then
      local_ver="$(docker image inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$img" 2>/dev/null \
        | awk -F= '$1 == "NODE_VERSION" || $1 == "COMPOSER_VERSION" { print $2; exit }')"
    fi
    remote_digest="$(fetch_remote_image_digest "$img" || true)"
    short_local="$(printf '%s' "$local_digests" | sed -n 's/.*@\(sha256:[0-9a-f]\{12\}\).*/\1/p')"
    [ -n "$short_local" ] || short_local="local"
    if [ -z "$remote_digest" ]; then
      log "  [tool] $img${local_ver:+ ($local_ver)}: cached ($short_local, remote check skipped/offline)"
    elif printf '%s' "$local_digests" | grep -Fq "$remote_digest"; then
      log "  [tool] $img${local_ver:+ ($local_ver)}: up to date ($short_local)"
    else
      short_remote="$(printf '%s' "$remote_digest" | cut -c1-19)"
      if [ "$AUTO_PULL_IMAGES" = "yes" ]; then
        log "  [tool] $img${local_ver:+ ($local_ver)}: update available ($short_local -> $short_remote), pulling..."
        docker pull "$img" >>"$LOG_FILE" 2>&1 && log "  [tool] $img: updated to $short_remote"
      else
        outdated=$((outdated + 1))
        log "  WARNING: newer container image available for $img ($short_local -> $short_remote). Run 'docker pull $img' or set AUTO_PULL_IMAGES=yes."
      fi
    fi
  done
  if [ "$outdated" -eq 0 ]; then
    log "Tool container check finished: all cached images are up to date."
  else
    log "Tool container check finished: $outdated image(s) have updates available."
  fi
}

check_tool_image_updates

# --- 4) Docker helper ----------------------------------------------------------
# Runs a container with the repo mounted read-only at /src and the output folder
# at /out. safe.directory avoids git "dubious ownership" errors inside the
# container. Extra docker options (-w, -v, ...) go before the image name.
run_docker() {
  docker run --rm --label "$SCAN_LABEL" \
    -e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0='*' \
    -v "$REPO_ROOT:/src:ro" -v "$OUT_DIR:/out" "$@"
}

# Result of each tool: "ok", "failed (exit N)" or, for optional/unselected tools,
# "not-applicable" / "skipped (...)".
STATUS_TRIVY="skipped (not selected)"
STATUS_GITLEAKS="skipped (not selected)"
STATUS_SEMGREP="skipped (not selected)"
if tool_enabled "npm-audit"; then STATUS_NPM="not-applicable"; else STATUS_NPM="skipped (not selected)"; fi
if tool_enabled "composer-audit"; then STATUS_COMPOSER="not-applicable"; else STATUS_COMPOSER="skipped (not selected)"; fi
if tool_enabled "osv-scanner"; then STATUS_OSV="${STATUS_OSV_DETECTED:-not-applicable}"; else STATUS_OSV="skipped (not selected)"; fi
if tool_enabled "hadolint"; then STATUS_HADOLINT="not-applicable"; else STATUS_HADOLINT="skipped (not selected)"; fi

# --- 5) Trivy: dependency CVEs + Dockerfile/IaC misconfigurations -------------
# Skips dependency folders (node_modules, vendor: the lockfile is the source of
# truth) and our own output.
if tool_enabled "trivy"; then
  STATUS_TRIVY="ok"
  step "Trivy (vulnerabilities + misconfigurations)..."
  run_docker -v "$TRIVY_CACHE_VOLUME:/root/.cache" "$TRIVY_IMAGE" \
    fs --quiet --scanners vuln,misconfig --format json --timeout 10m \
    --skip-dirs "**/node_modules" --skip-dirs "**/vendor" --skip-dirs "$ANALYSIS_DIR_NAME" --skip-dirs ".git" \
    --output /out/raw/trivy.json /src 2>"$RAW_DIR/trivy.log"
  rc=$?; [ $rc -eq 0 ] || { STATUS_TRIVY="failed (exit $rc)"; log "  WARNING: trivy $STATUS_TRIVY, see raw/trivy.log"; }
fi

# --- 6) Gitleaks: secrets in the branch history and in the working tree -------
# The config extends the default rules and ignores dependency/build folders.
# "git" scans every commit reachable from HEAD (current branch history).
# "dir" scans the files as they are on disk now (includes uncommitted changes).
# --redact hides the secret values in the output.
if tool_enabled "gitleaks"; then
  STATUS_GITLEAKS="ok"
  step "Gitleaks (branch history + working tree)..."
  cat > "$RAW_DIR/gitleaks.toml" <<'TOML'
[extend]
useDefault = true

[[allowlists]]
description = "Dependencies, build output and this script's own reports"
paths = ['''(^|/)(node_modules|vendor|analysis|dist|build|coverage|\.git)/''']
TOML
  run_docker "$GITLEAKS_IMAGE" git --log-opts="HEAD" --redact --no-banner --exit-code 0 \
    --config /out/raw/gitleaks.toml --report-format json --report-path /out/raw/gitleaks-history.json /src \
    2>"$RAW_DIR/gitleaks-history.log"
  rc=$?; [ $rc -eq 0 ] || { STATUS_GITLEAKS="failed (exit $rc)"; log "  WARNING: gitleaks history $STATUS_GITLEAKS, see raw/gitleaks-history.log"; }
  run_docker "$GITLEAKS_IMAGE" dir --redact --no-banner --exit-code 0 \
    --config /out/raw/gitleaks.toml --report-format json --report-path /out/raw/gitleaks-worktree.json /src \
    2>"$RAW_DIR/gitleaks-worktree.log"
  rc=$?; [ $rc -eq 0 ] || { STATUS_GITLEAKS="failed (exit $rc)"; log "  WARNING: gitleaks working tree $STATUS_GITLEAKS, see raw/gitleaks-worktree.log"; }
fi

# --- 7) Semgrep: static code analysis (SAST) -----------------------------------
# Semgrep honors .gitignore, so ignored folders such as node_modules are skipped.
# Metrics are disabled; the ruleset is downloaded from the Semgrep registry.
if tool_enabled "semgrep"; then
  STATUS_SEMGREP="ok"
  step "Semgrep (static analysis, ruleset p/default)..."
  run_docker -w /src "$SEMGREP_IMAGE" \
    semgrep scan --config p/default --metrics=off --json --quiet --timeout 30 --max-target-bytes 1000000 \
    --exclude node_modules --exclude vendor --exclude dist --exclude build --exclude coverage --exclude "$ANALYSIS_DIR_NAME" \
    --exclude '*.min.js' --output /out/raw/semgrep.json . 2>"$RAW_DIR/semgrep.log"
  rc=$?; [ $rc -eq 0 ] || { STATUS_SEMGREP="failed (exit $rc)"; log "  WARNING: semgrep $STATUS_SEMGREP, see raw/semgrep.log"; }
fi

# --- 8) npm audit: vulnerable npm dependencies (Node.js projects only) --------
# Runs for every package.json found (repo root and subfolders, including test/ and
# examples/ folders). Each project with its own lockfile is audited in its own
# container (results in raw/npm-audit/<n>_<dir>.json); projects covered by an
# ancestor lockfile (npm workspaces) are reported as "covered" and projects with no
# lockfile at all as "skipped": the project is never modified. npm audit exits
# with 1 when it finds vulnerabilities, so success means "valid JSON report with
# a metadata block". The per-project result table is raw/npm-audit-projects.tsv:
#   dir <TAB> lockfile <TAB> status <TAB> slug <TAB> note
slug_for() {
  local n="$1" d="$2"
  if [ "$d" = "." ]; then d="root"; fi
  printf '%02d_%s' "$n" "$(printf '%s' "$d" | tr -c 'A-Za-z0-9._-' '_')"
}
workdir_for() { if [ "$1" = "." ]; then printf '/src'; else printf '/src/%s' "$1"; fi; }

if [ "$IS_NODE" = "yes" ]; then
  step "npm audit ($NODE_TOTAL Node.js project(s) detected, $NODE_AUDITABLE with lockfile)..."
  NPM_RESULTS="$RAW_DIR/npm-audit-projects.tsv"
  mkdir -p "$RAW_DIR/npm-audit"
  : > "$NPM_RESULTS"
  idx=0; npm_ok=0; npm_failed=0
  while IFS=$'\t' read -r p_dir p_lock p_action p_note; do
    [ -n "$p_dir" ] || continue
    idx=$((idx + 1))
    slug="$(slug_for "$idx" "$p_dir")"
    if [ "$p_action" != "audit" ]; then
      printf '%s\t%s\t%s\t%s\t%s\n' "$p_dir" "$p_lock" "$p_action" "$slug" "$p_note" >> "$NPM_RESULTS"
      log "  $p_dir: $p_action ($p_note)"
      continue
    fi
    docker run --rm --label "$SCAN_LABEL" -v "$REPO_ROOT:/src:ro" -w "$(workdir_for "$p_dir")" "$NODE_IMAGE" npm audit --json \
      >"$RAW_DIR/npm-audit/$slug.json" 2>"$RAW_DIR/npm-audit/$slug.log" </dev/null
    rc=$?
    if { [ $rc -eq 0 ] || [ $rc -eq 1 ]; } && grep -q '"metadata"' "$RAW_DIR/npm-audit/$slug.json"; then
      p_status="ok"; npm_ok=$((npm_ok + 1))
    else
      p_status="failed (exit $rc)"; npm_failed=$((npm_failed + 1))
      log "  WARNING: npm audit in $p_dir $p_status, see raw/npm-audit/$slug.json and $slug.log"
    fi
    printf '%s\t%s\t%s\t%s\t%s\n' "$p_dir" "$p_lock" "$p_status" "$slug" "-" >> "$NPM_RESULTS"
  done <<< "$NODE_PROJECTS"
  if [ $((npm_ok + npm_failed)) -eq 0 ]; then
    STATUS_NPM="skipped (no package-lock.json or npm-shrinkwrap.json in any of the $NODE_TOTAL project(s))"
    log "  Skipped: $STATUS_NPM"
  elif [ $npm_failed -gt 0 ]; then
    STATUS_NPM="failed ($npm_failed of $((npm_ok + npm_failed)) project(s))"
  else
    STATUS_NPM="ok"
  fi
fi

# --- 8b) composer audit: vulnerable Composer dependencies (PHP projects only) --
# Same discovery, covered/skipped rules and result layout as npm audit, for every
# composer.json found. `composer audit --locked` reads composer.lock only: nothing
# is installed and the repo is mounted read-only. composer.lock is copied next to
# each report because `composer audit` does not print installed versions. The exit
# code of composer audit is a bitmask, so success means "JSON with an advisories key".
if [ "$IS_PHP" = "yes" ]; then
  step "composer audit ($PHP_TOTAL PHP project(s) detected, $PHP_AUDITABLE with composer.lock)..."
  COMPOSER_RESULTS="$RAW_DIR/composer-audit-projects.tsv"
  mkdir -p "$RAW_DIR/composer-audit"
  : > "$COMPOSER_RESULTS"
  idx=0; comp_ok=0; comp_failed=0
  while IFS=$'\t' read -r p_dir p_lock p_action p_note; do
    [ -n "$p_dir" ] || continue
    idx=$((idx + 1))
    slug="$(slug_for "$idx" "$p_dir")"
    if [ "$p_action" != "audit" ]; then
      printf '%s\t%s\t%s\t%s\t%s\n' "$p_dir" "$p_lock" "$p_action" "$slug" "$p_note" >> "$COMPOSER_RESULTS"
      log "  $p_dir: $p_action ($p_note)"
      continue
    fi
    docker run --rm --label "$SCAN_LABEL" -e COMPOSER_ALLOW_SUPERUSER=1 -e COMPOSER_NO_INTERACTION=1 \
      -v "$REPO_ROOT:/src:ro" -w "$(workdir_for "$p_dir")" "$COMPOSER_IMAGE" \
      composer audit --locked --format=json --no-interaction \
      >"$RAW_DIR/composer-audit/$slug.json" 2>"$RAW_DIR/composer-audit/$slug.log" </dev/null
    rc=$?
    cp "$REPO_ROOT/$p_lock" "$RAW_DIR/composer-audit/$slug.lock.json" 2>/dev/null
    if [ $rc -lt 64 ] && grep -q '"advisories"' "$RAW_DIR/composer-audit/$slug.json"; then
      p_status="ok"; comp_ok=$((comp_ok + 1))
    else
      p_status="failed (exit $rc)"; comp_failed=$((comp_failed + 1))
      log "  WARNING: composer audit in $p_dir $p_status, see raw/composer-audit/$slug.json and $slug.log"
    fi
    printf '%s\t%s\t%s\t%s\t%s\n' "$p_dir" "$p_lock" "$p_status" "$slug" "-" >> "$COMPOSER_RESULTS"
  done <<< "$PHP_PROJECTS"
  if [ $((comp_ok + comp_failed)) -eq 0 ]; then
    STATUS_COMPOSER="skipped (no composer.lock in any of the $PHP_TOTAL project(s))"
    log "  Skipped: $STATUS_COMPOSER"
  elif [ $comp_failed -gt 0 ]; then
    STATUS_COMPOSER="failed ($comp_failed of $((comp_ok + comp_failed)) project(s))"
  else
    STATUS_COMPOSER="ok"
  fi
fi

# --- 9) OSV-Scanner: vulnerable dependencies via osv.dev (Python / Node.js) --
# Runs only when a Python manifest or a Node.js lockfile exists (see section 2).
# Python requirements are resolved transitively through deps.dev. Only package
# names and versions are sent to osv.dev / deps.dev; git-ignored files are skipped.
# Exit codes: 0 = no vulnerabilities, 1 = vulnerabilities found, 128 = no
# packages found, anything else = error.
if [ "$RUN_OSV" = "yes" ]; then
  step "OSV-Scanner (dependency vulnerabilities via osv.dev)..."
  run_docker "$OSV_IMAGE" scan source -r --format json --output-file /out/raw/osv-scanner.json \
    --x-exclude node_modules --x-exclude "$ANALYSIS_DIR_NAME" /src >"$RAW_DIR/osv-scanner.log" 2>&1
  rc=$?
  if { [ $rc -eq 0 ] || [ $rc -eq 1 ]; } && grep -q '"results"' "$RAW_DIR/osv-scanner.json" 2>/dev/null; then
    STATUS_OSV="ok"
  elif [ $rc -eq 128 ]; then
    STATUS_OSV="skipped (no packages found; manifests may be git-ignored)"; log "  Skipped: $STATUS_OSV"
  else
    STATUS_OSV="failed (exit $rc)"; log "  WARNING: osv-scanner $STATUS_OSV, see raw/osv-scanner.log"
  fi
elif [ "$STATUS_OSV" != "not-applicable" ]; then
  log "OSV-Scanner: $STATUS_OSV"
fi

# --- 10) Hadolint: Dockerfile lint (only if Dockerfiles exist) ----------------
# Offline, single binary. --no-fail keeps exit code 0 when rules are violated, so
# any other exit code is a real error. A .hadolint.yaml at the repo root is honored.
if [ "$RUN_HADOLINT" = "yes" ]; then
  step "Hadolint (${#DOCKERFILES[@]} Dockerfile(s) detected)..."
  run_docker -w /src "$HADOLINT_IMAGE" hadolint -f json --no-fail "${DOCKERFILES[@]}" \
    >"$RAW_DIR/hadolint.json" 2>"$RAW_DIR/hadolint.log"
  rc=$?
  if [ $rc -eq 0 ] && grep -q '^\[' "$RAW_DIR/hadolint.json"; then
    STATUS_HADOLINT="ok"
  else
    STATUS_HADOLINT="failed (exit $rc)"; log "  WARNING: hadolint $STATUS_HADOLINT, see raw/hadolint.log"
  fi
fi

# --- 11) Markdown & summary.json reports --------------------------------------
# None of the tools emits Markdown, so a small Node script (embedded below and
# run inside a Docker image, no local Node needed) converts the raw JSON files
# into trivy.md, gitleaks.md, semgrep.md, npm-audit.md, composer-audit.md,
# osv-scanner.md,
# hadolint.md (when applicable), summary.md and summary.json (schema v1).
log "Building Markdown reports..."
cat > "$RAW_DIR/to-markdown.js" <<'NODEJS'
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const RAW = '/out/raw';
const env = process.env;
const MAX_ROWS = 1000;

const SEV = {
  CRITICAL: 'CRITICAL',
  HIGH: 'HIGH',
  ERROR: 'HIGH',
  SECRET: 'HIGH',
  MODERATE: 'MEDIUM',
  MEDIUM: 'MEDIUM',
  WARNING: 'MEDIUM',
  LOW: 'LOW',
  INFO: 'INFO',
  STYLE: 'INFO',
  UNKNOWN: 'INFO',
};
const NORM_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const normSev = (s) => SEV[String(s || '').toUpperCase()] || 'INFO';
const normRank = (s) => {
  const idx = NORM_ORDER.indexOf(normSev(s));
  return idx === -1 ? NORM_ORDER.length : idx;
};
const relPath = (p) => String(p || '').replace(/^\/src\//, '').replace(/^\.\//, '');

const ADV_RE = /\b(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d+|GO-\d{4}-\d+|PKSA-[a-z0-9]+(?:-[a-z0-9]+)+)\b/gi;
const normAdvId = (raw) => {
  const s = String(raw || '').trim();
  return /^ghsa-/i.test(s) ? `GHSA-${s.slice(5).toLowerCase()}` : s.toUpperCase();
};
const extractAliases = (...inputs) => {
  const out = new Set();
  for (const item of inputs.flat(Infinity)) {
    if (!item) continue;
    const matches = String(item).match(ADV_RE);
    if (matches) matches.forEach((m) => out.add(normAdvId(m)));
  }
  return [...out].sort();
};

const PYTHON_MANIFEST_RE = /(?:^|\/)(?:requirements[^/]*\.txt|poetry\.lock|Pipfile\.lock|pdm\.lock|uv\.lock|pylock(?:\.[^/]+)?\.toml)$/i;
const normPkgKey = (filePath, pkgName) => {
  const raw = String(pkgName || '').trim().toLowerCase();
  if (!raw) return '';
  return PYTHON_MANIFEST_RE.test(String(filePath || '')) ? raw.replace(/[-_.]+/g, '-') : raw;
};

const FINDINGS = [];
const ordinals = {};
const addFinding = (keyParts, f) => {
  const base = [f.tool, f.scope, ...keyParts.map((k) => String(k ?? ''))].join('|');
  ordinals[base] = (ordinals[base] || 0) + 1;
  const id = crypto.createHash('sha1').update(`${base}|${ordinals[base]}`).digest('hex').slice(0, 16);
  const aliases = extractAliases(f.rule, f.aliases || []);
  FINDINGS.push({
    id,
    tool: f.tool,
    scope: f.scope,
    severity: normSev(f.native_severity),
    native_severity: String(f.native_severity || 'UNKNOWN'),
    rule: String(f.rule || ''),
    file: f.file,
    line: typeof f.line === 'number' && f.line > 0 ? f.line : null,
    title: String(f.title || ''),
    commit: f.commit || null,
    package: f.package || null,
    installed: f.installed || null,
    fixed: f.fixed || null,
    detected_by: [f.tool],
    aliases,
  });
};

const TOOL_PRIORITY = { trivy: 0, 'osv-scanner': 1, 'composer-audit': 2, 'npm-audit': 3 };
const toolPrio = (tool) => (tool in TOOL_PRIORITY ? TOOL_PRIORITY[tool] : 99);
const hasOverlap = (setA, arrB) => arrB.some((x) => setA.has(x));

const mergeGroup = (members) => {
  const ordered = [...members].sort((a, b) => toolPrio(a.tool) - toolPrio(b.tool) || a.id.localeCompare(b.id));
  const primary = ordered[0];
  let bestSev = primary.severity;
  for (const m of ordered) {
    if (normRank(m.severity) < normRank(bestSev)) bestSev = m.severity;
  }
  const allAliases = [...new Set(ordered.flatMap((m) => m.aliases || []))].sort();
  const cveAlias = allAliases.find((a) => a.startsWith('CVE-'));
  const bestRule = primary.rule.toUpperCase().startsWith('CVE-')
    ? primary.rule
    : (cveAlias || primary.rule);
  const detectedBy = [...new Set(ordered.flatMap((m) => m.detected_by || [m.tool]))];

  return {
    ...primary,
    severity: bestSev,
    rule: bestRule,
    title: ordered.map((m) => m.title).find((t) => t && !t.startsWith('via ')) || primary.title,
    installed: primary.installed || ordered.map((m) => m.installed).find(Boolean) || null,
    fixed: primary.fixed || ordered.map((m) => m.fixed).find(Boolean) || null,
    detected_by: detectedBy,
    aliases: allAliases,
  };
};

const deduplicateFindings = (items) => {
  const buckets = new Map();
  const passthrough = [];

  items.forEach((f, idx) => {
    if (f.package && (f.tool === 'trivy' || f.tool === 'osv-scanner' || f.tool === 'composer-audit' || f.tool === 'npm-audit')) {
      const fNorm = relPath(f.file).toLowerCase();
      const pNorm = normPkgKey(fNorm, f.package);
      const bKey = `${fNorm}|${pNorm}`;
      if (!buckets.has(bKey)) buckets.set(bKey, []);
      buckets.get(bKey).push({ f, idx });
    } else {
      passthrough.push({ f, idx });
    }
  });

  const mergedWithPos = [...passthrough];
  for (const entries of buckets.values()) {
    const precise = entries.filter((e) => e.f.tool !== 'npm-audit');
    const npmOnes = entries.filter((e) => e.f.tool === 'npm-audit');
    const groups = [];

    for (const entry of precise) {
      const aliasList = entry.f.aliases || [];
      const matchingIdx = [];
      groups.forEach((g, gIdx) => {
        if (aliasList.length > 0 && hasOverlap(g.aliasSet, aliasList)) matchingIdx.push(gIdx);
      });
      if (!matchingIdx.length) {
        groups.push({
          members: [entry.f],
          minIdx: entry.idx,
          aliasSet: new Set(aliasList),
        });
      } else {
        const target = groups[matchingIdx[0]];
        target.members.push(entry.f);
        target.minIdx = Math.min(target.minIdx, entry.idx);
        aliasList.forEach((a) => target.aliasSet.add(a));
        for (let k = matchingIdx.length - 1; k >= 1; k--) {
          const other = groups[matchingIdx[k]];
          target.members.push(...other.members);
          target.minIdx = Math.min(target.minIdx, other.minIdx);
          other.aliasSet.forEach((a) => target.aliasSet.add(a));
          groups.splice(matchingIdx[k], 1);
        }
      }
    }

    for (const npmEntry of npmOnes) {
      const npmAliases = npmEntry.f.aliases || [];
      if (npmAliases.length > 0 && groups.length > 0) {
        const coveredAliases = new Set();
        for (const g of groups) {
          const matchedHere = npmAliases.filter((a) => g.aliasSet.has(a));
          if (matchedHere.length > 0) {
            g.members.push(npmEntry.f);
            g.minIdx = Math.min(g.minIdx, npmEntry.idx);
            matchedHere.forEach((a) => coveredAliases.add(a));
          }
        }
        if (coveredAliases.size === npmAliases.length) continue;
      }
      groups.push({
        members: [npmEntry.f],
        minIdx: npmEntry.idx,
        aliasSet: new Set(npmAliases),
      });
    }

    for (const g of groups) {
      mergedWithPos.push({ f: mergeGroup(g.members), idx: g.minIdx });
    }
  }

  return mergedWithPos.sort((a, b) => a.idx - b.idx).map((x) => x.f);
};

const byFileLine = (fa, la, ra = () => '') => (a, b) =>
  String(fa(a) || '').localeCompare(String(fa(b) || ''))
  || ((la(a) || 0) - (la(b) || 0))
  || String(ra(a) || '').localeCompare(String(ra(b) || ''));

const readJson = (file) => {
  try { return JSON.parse(fs.readFileSync(path.join(RAW, file), 'utf8')); } catch (e) { return null; }
};
const cell = (value, max = 160) => {
  const text = String(value === undefined || value === null ? '' : value).replace(/\s+/g, ' ').trim();
  return (text.length > max ? text.slice(0, max - 1) + '…' : text).replace(/\|/g, '\\|');
};
const table = (headers, rows) => {
  if (!rows.length) return '_No findings._';
  const shown = rows.slice(0, MAX_ROWS);
  const lines = [
    `| ${headers.join(' | ')} |`,
    `|${headers.map(() => '---').join('|')}|`,
    ...shown.map((row) => `| ${row.map((c) => cell(c)).join(' | ')} |`),
  ];
  if (rows.length > MAX_ROWS) lines.push('', `_Showing ${MAX_ROWS} of ${rows.length} rows. See raw/ for the full list._`);
  return lines.join('\n');
};
const SEVERITY_ORDER = ['CRITICAL', 'ERROR', 'HIGH', 'WARNING', 'MODERATE', 'MEDIUM', 'LOW', 'INFO', 'STYLE', 'UNKNOWN'];
const rank = (s) => { const i = SEVERITY_ORDER.indexOf(String(s).toUpperCase()); return i === -1 ? SEVERITY_ORDER.length : i; };
const bySeverity = (a, b) => rank(a[0]) - rank(b[0]);
const countBy = (rows) => rows.reduce((acc, row) => { acc[row[0]] = (acc[row[0]] || 0) + 1; return acc; }, {});
const countText = (counts) => {
  const keys = Object.keys(counts).sort((a, b) => rank(a) - rank(b));
  return keys.length ? keys.map((k) => `${k}: ${counts[k]}`).join(', ') : 'none';
};
const unavailable = (title, status) => `# ${title}\n\n_Report not available. Tool status: ${status}. See raw/ logs._\n`;

// Trivy: vulnerabilities and misconfigurations grouped per scanned target
const buildTrivy = () => {
  if (String(env.STATUS_TRIVY || '').startsWith('skipped')) return { md: null, total: null, detail: env.STATUS_TRIVY };
  const data = readJson('trivy.json');
  if (!data) return { md: unavailable('Trivy', env.STATUS_TRIVY), total: null, detail: 'n/a' };
  const vulns = [];
  const misconfigs = [];
  const rawVulns = [];
  const rawMisconfigs = [];
  for (const result of data.Results || []) {
    for (const v of result.Vulnerabilities || []) {
      vulns.push([v.Severity, v.VulnerabilityID, result.Target, v.PkgName, v.InstalledVersion, v.FixedVersion || '-', v.Title]);
      rawVulns.push({ target: relPath(result.Target), v });
    }
    for (const m of result.Misconfigurations || []) {
      misconfigs.push([m.Severity, m.ID, result.Target, (m.CauseMetadata && m.CauseMetadata.StartLine) || '', m.Title, m.Resolution]);
      rawMisconfigs.push({ target: relPath(result.Target), m });
    }
  }
  rawVulns
    .sort((a, b) => a.target.localeCompare(b.target) || String(a.v.PkgName || '').localeCompare(String(b.v.PkgName || '')) || String(a.v.VulnerabilityID || '').localeCompare(String(b.v.VulnerabilityID || '')))
    .forEach(({ target, v }) => addFinding([target, v.PkgName, v.VulnerabilityID], {
      tool: 'trivy',
      scope: 'worktree',
      native_severity: v.Severity,
      rule: v.VulnerabilityID,
      file: target,
      line: null,
      title: v.Title || v.Description || v.VulnerabilityID,
      package: v.PkgName || null,
      installed: v.InstalledVersion || null,
      fixed: v.FixedVersion || null,
      aliases: extractAliases(v.VulnerabilityID, v.PrimaryURL, v.References),
    }));
  rawMisconfigs
    .sort(byFileLine((x) => x.target, (x) => x.m.CauseMetadata && x.m.CauseMetadata.StartLine, (x) => x.m.ID))
    .forEach(({ target, m }) => addFinding([target, m.ID], {
      tool: 'trivy',
      scope: 'worktree',
      native_severity: m.Severity,
      rule: m.ID,
      file: target,
      line: (m.CauseMetadata && m.CauseMetadata.StartLine) || null,
      title: m.Title || m.Description || m.ID,
    }));
  vulns.sort(bySeverity);
  misconfigs.sort(bySeverity);
  const md = [
    '# Trivy', '',
    `- Vulnerabilities: ${vulns.length} (${countText(countBy(vulns))})`,
    `- Misconfigurations: ${misconfigs.length} (${countText(countBy(misconfigs))})`, '',
    '## Vulnerabilities', '',
    table(['Severity', 'ID', 'Target', 'Package', 'Installed', 'Fixed in', 'Title'], vulns), '',
    '## Misconfigurations', '',
    table(['Severity', 'ID', 'Target', 'Line', 'Title', 'Resolution'], misconfigs), '',
  ].join('\n');
  return { md, total: vulns.length + misconfigs.length, detail: `${vulns.length} vulnerabilities (${countText(countBy(vulns))}), ${misconfigs.length} misconfigurations` };
};

// Gitleaks: history of the current branch and current files on disk (secrets are redacted)
const buildGitleaks = () => {
  if (String(env.STATUS_GITLEAKS || '').startsWith('skipped')) return { md: null, total: null, detail: env.STATUS_GITLEAKS };
  const history = readJson('gitleaks-history.json');
  const worktree = readJson('gitleaks-worktree.json');
  if (!history && !worktree) return { md: unavailable('Gitleaks', env.STATUS_GITLEAKS), total: null, detail: 'n/a' };
  [...(history || [])]
    .sort((a, b) => String(a.Fingerprint || '').localeCompare(String(b.Fingerprint || '')))
    .forEach((f) => addFinding([f.Fingerprint || `${f.Commit}:${relPath(f.File)}:${f.RuleID}:${f.StartLine}`], {
      tool: 'gitleaks',
      scope: 'history',
      native_severity: 'SECRET',
      rule: f.RuleID,
      file: relPath(f.File),
      line: f.StartLine || null,
      title: f.Description,
      commit: (f.Commit || '').slice(0, 8) || null,
    }));
  [...(worktree || [])]
    .sort(byFileLine((f) => relPath(f.File), (f) => f.StartLine, (f) => f.RuleID))
    .forEach((f) => addFinding([relPath(f.File), f.RuleID], {
      tool: 'gitleaks',
      scope: 'worktree',
      native_severity: 'SECRET',
      rule: f.RuleID,
      file: relPath(f.File),
      line: f.StartLine || null,
      title: f.Description,
    }));
  const section = (title, findings, withCommit) => {
    if (!findings) return [`## ${title}`, '', '_Report not available. See raw/ logs._', ''];
    const rows = findings.map((f) => withCommit
      ? [f.RuleID, f.File, f.StartLine, (f.Commit || '').slice(0, 8), (f.Date || '').slice(0, 10), f.Description]
      : [f.RuleID, f.File, f.StartLine, f.Description]);
    const headers = withCommit ? ['Rule', 'File', 'Line', 'Commit', 'Date', 'Description'] : ['Rule', 'File', 'Line', 'Description'];
    return [`## ${title} (${findings.length})`, '', table(headers, rows), ''];
  };
  const md = [
    '# Gitleaks', '',
    'Secret values are redacted. Rotate any real secret found, even if it was already removed from the code, because it remains in the git history.', '',
    ...section('Branch history (commits reachable from HEAD)', history, true),
    ...section('Working tree (files on disk, includes uncommitted and git-ignored files)', worktree, false),
  ].join('\n');
  const h = history ? history.length : 0;
  const w = worktree ? worktree.length : 0;
  return { md, total: h + w, detail: `${h} in history, ${w} in working tree` };
};

// Semgrep: static analysis findings
const buildSemgrep = () => {
  if (String(env.STATUS_SEMGREP || '').startsWith('skipped')) return { md: null, total: null, detail: env.STATUS_SEMGREP };
  const data = readJson('semgrep.json');
  if (!data) return { md: unavailable('Semgrep', env.STATUS_SEMGREP), total: null, detail: 'n/a' };
  [...(data.results || [])]
    .sort(byFileLine((r) => relPath(r.path), (r) => r.start && r.start.line, (r) => r.check_id))
    .forEach((r) => addFinding([relPath(r.path), r.check_id], {
      tool: 'semgrep',
      scope: 'worktree',
      native_severity: (r.extra && r.extra.severity) || 'UNKNOWN',
      rule: r.check_id,
      file: relPath(r.path),
      line: (r.start && r.start.line) || null,
      title: (r.extra && r.extra.message) || r.check_id,
    }));
  const rows = (data.results || []).map((r) => [
    (r.extra && r.extra.severity) || 'UNKNOWN', r.check_id, r.path, (r.start && r.start.line) || '', r.extra && r.extra.message,
  ]).sort(bySeverity);
  const errors = (data.errors || []).length;
  const md = [
    '# Semgrep', '',
    `- Findings: ${rows.length} (${countText(countBy(rows))})`,
    `- Scan errors (files skipped or rules failed): ${errors}`, '',
    table(['Severity', 'Rule', 'File', 'Line', 'Message'], rows), '',
  ].join('\n');
  return { md, total: rows.length, detail: `${rows.length} findings (${countText(countBy(rows))}), ${errors} scan errors` };
};

// Per-project result tables written by security-scan.sh (npm audit / composer audit):
//   dir <TAB> lockfile <TAB> status <TAB> slug <TAB> note
// Returns null when the file does not exist (older layout: a single root project).
const readProjects = (file) => {
  try {
    return fs.readFileSync(path.join(RAW, file), 'utf8')
      .split('\n').map((l) => l.replace(/\r$/, '')).filter(Boolean)
      .map((l) => {
        const [dir, lockfile, status, slug, ...note] = l.split('\t');
        return { dir, lockfile, status, slug, note: note.join('\t') };
      });
  } catch (e) { return null; }
};
const projectLabel = (p) => (p.dir === '.' ? '. (root)' : p.dir);
const projectsTable = (projects) => table(
  ['Project', 'Lockfile', 'Status', 'Note'],
  projects.map((p) => [projectLabel(p), p.lockfile, p.status, p.note === '-' ? '' : p.note]),
);
const projectsSummary = (projects, audited) => {
  const covered = projects.filter((p) => p.status === 'covered').length;
  const skipped = projects.filter((p) => p.status === 'skipped').length;
  const failed = projects.filter((p) => String(p.status).startsWith('failed')).length;
  return `${projects.length} detected, ${audited} audited` +
    `${covered ? `, ${covered} covered by a parent lockfile` : ''}${skipped ? `, ${skipped} skipped` : ''}${failed ? `, ${failed} failed` : ''}`;
};

// npm audit: vulnerable npm packages (every Node.js project with a lockfile)
const buildNpmAudit = () => {
  const status = env.STATUS_NPM;
  if (status.startsWith('skipped')) return { md: null, total: null, detail: status };
  // Older layout (single root project): raw/npm-audit.json + NPM_LOCKFILE
  const projects = readProjects('npm-audit-projects.tsv') || [{
    dir: '.', lockfile: env.NPM_LOCKFILE || 'package-lock.json', status: status.startsWith('failed') ? status : 'ok', slug: null, note: '-',
  }];
  const sections = [];
  const rowsAll = [];
  let deps = 0;
  let audited = 0;
  for (const p of projects) {
    if (p.status !== 'ok') continue;
    const data = readJson(p.slug ? `npm-audit/${p.slug}.json` : 'npm-audit.json');
    if (!data || !data.metadata) { p.status = 'failed (invalid report)'; continue; }
    audited++;
    const isRoot = p.dir === '.';
    const lockTarget = p.lockfile && p.lockfile !== '-' ? p.lockfile : 'package-lock.json';
    const projDeps = (data.metadata.dependencies && data.metadata.dependencies.total) || 0;
    deps += projDeps;
    const vulnMap = data.vulnerabilities || {};
    const vulnEntries = Object.values(vulnMap).sort((a, b) => String(a.name || '').localeCompare(String(b.name || '')));
    const rows = vulnEntries.map((v) => {
      const advisoryObjs = (v.via || []).filter((x) => typeof x === 'object');
      const advisories = [...new Set(advisoryObjs
        .map((x) => `${x.title}${x.url ? ` (${x.url.split('/').pop()})` : ''}`))];
      const via = (v.via || []).filter((x) => typeof x === 'string');
      const fix = v.fixAvailable && typeof v.fixAvailable === 'object'
        ? `${v.fixAvailable.name}@${v.fixAvailable.version}${v.fixAvailable.isSemVerMajor ? ' (major)' : ''}`
        : (v.fixAvailable ? 'yes' : 'none');
      const summaryText = advisories.length ? advisories.join('; ') : `via ${via.join(', ')}`;
      const isPureCascadeWrapper = advisoryObjs.length === 0 && via.length > 0 && via.some((depName) => Boolean(vulnMap[depName]));
      if (!isPureCascadeWrapper) {
        // Root findings keep their historical id (no lockfile in the key) so the new/fixed diff is stable.
        addFinding(isRoot ? [v.name] : [lockTarget, v.name], {
          tool: 'npm-audit',
          scope: 'worktree',
          native_severity: String(v.severity || 'INFO').toUpperCase(),
          rule: v.name,
          file: lockTarget,
          line: null,
          title: summaryText,
          package: v.name,
          installed: v.range || null,
          fixed: fix === 'none' ? null : fix,
          aliases: extractAliases(advisoryObjs.map((x) => [x.url, x.title])),
        });
      }
      return [String(v.severity).toUpperCase(), v.name, v.isDirect ? 'direct' : 'transitive', v.range, fix, summaryText];
    }).sort(bySeverity);
    rowsAll.push(...rows);
    sections.push(
      `## Project: ${projectLabel(p)}`, '',
      `- Lockfile: ${lockTarget}`,
      `- Vulnerable packages: ${rows.length} (${countText(countBy(rows))})`,
      `- Dependencies audited: ${projDeps}`, '',
      table(['Severity', 'Package', 'Type', 'Affected range', 'Fix available', 'Advisories'], rows), '',
    );
  }
  if (audited === 0) return { md: unavailable('npm audit', status), total: null, detail: 'n/a' };
  const md = [
    '# npm audit', '',
    `- Projects: ${projectsSummary(projects, audited)}`,
    `- Vulnerable packages: ${rowsAll.length} (${countText(countBy(rowsAll))})`,
    `- Dependencies audited: ${deps}`, '',
    '## Projects', '', projectsTable(projects), '',
    ...sections,
  ].join('\n');
  return { md, total: rowsAll.length, detail: `${rowsAll.length} vulnerable packages (${countText(countBy(rowsAll))}), ${deps} dependencies audited in ${audited} of ${projects.length} project(s)` };
};

// composer audit: vulnerable Composer packages (every PHP project with a composer.lock)
const buildComposerAudit = () => {
  const status = env.STATUS_COMPOSER;
  if (status.startsWith('skipped')) return { md: null, total: null, detail: status };
  const projects = readProjects('composer-audit-projects.tsv') || [];
  const sections = [];
  const rowsAll = [];
  const abandonedRows = [];
  let audited = 0;
  for (const p of projects) {
    if (p.status !== 'ok') continue;
    const data = readJson(`composer-audit/${p.slug}.json`);
    if (!data || typeof data !== 'object' || !('advisories' in data)) { p.status = 'failed (invalid report)'; continue; }
    audited++;
    const lock = readJson(`composer-audit/${p.slug}.lock.json`) || {};
    const versions = new Map();
    for (const pk of [...(lock.packages || []), ...(lock['packages-dev'] || [])]) {
      if (pk && pk.name) versions.set(String(pk.name).toLowerCase(), String(pk.version || '').replace(/^v(?=\d)/, '') || null);
    }
    // composer prints {"advisories": {"vendor/pkg": [ {...}, ... ]}} (or [] when clean)
    const advisories = [];
    const adv = data.advisories;
    if (Array.isArray(adv)) {
      adv.forEach((a) => { if (a && typeof a === 'object') advisories.push(a); });
    } else if (adv && typeof adv === 'object') {
      for (const [name, items] of Object.entries(adv)) {
        for (const a of (Array.isArray(items) ? items : Object.values(items || {}))) if (a) advisories.push({ packageName: name, ...a });
      }
    }
    advisories.sort((a, b) => String(a.packageName || '').localeCompare(String(b.packageName || ''))
      || String(a.advisoryId || '').localeCompare(String(b.advisoryId || '')));
    const rows = advisories.map((a) => {
      const pkg = String(a.packageName || '');
      const rule = String(a.cve || a.advisoryId || 'COMPOSER-ADVISORY');
      const installed = versions.get(pkg.toLowerCase()) || null;
      addFinding([p.lockfile, pkg, a.advisoryId || rule], {
        tool: 'composer-audit',
        scope: 'worktree',
        native_severity: a.severity || 'UNKNOWN',
        rule,
        file: p.lockfile,
        line: null,
        title: a.title || rule,
        package: pkg || null,
        installed,
        fixed: null,
        aliases: extractAliases(a.cve, a.advisoryId, a.link, (a.sources || []).map((s) => [s.remoteId, s.name])),
      });
      return [String(a.severity || 'UNKNOWN').toUpperCase(), [a.cve, a.advisoryId].filter(Boolean).join(', '), pkg, installed || '-', a.affectedVersions, a.title, a.link];
    }).sort(bySeverity);
    rowsAll.push(...rows);
    const abandoned = data.abandoned && !Array.isArray(data.abandoned) ? Object.entries(data.abandoned) : [];
    abandoned.forEach(([name, replacement]) => abandonedRows.push([projectLabel(p), name, replacement || '-']));
    sections.push(
      `## Project: ${projectLabel(p)}`, '',
      `- Lockfile: ${p.lockfile}`,
      `- Advisories: ${rows.length} (${countText(countBy(rows))})`, '',
      table(['Severity', 'ID', 'Package', 'Installed', 'Affected versions', 'Title', 'Link'], rows), '',
    );
  }
  if (audited === 0) return { md: unavailable('composer audit', status), total: null, detail: 'n/a' };
  const md = [
    '# composer audit', '',
    `- Projects: ${projectsSummary(projects, audited)}`,
    `- Advisories: ${rowsAll.length} (${countText(countBy(rowsAll))})`,
    `- Abandoned packages (informational): ${abandonedRows.length}`,
    '- Severity is reported by Packagist only for newer Composer versions; UNKNOWN is shown as INFO and raised when Trivy / OSV-Scanner report the same CVE.', '',
    '## Projects', '', projectsTable(projects), '',
    ...sections,
    ...(abandonedRows.length ? ['## Abandoned packages (informational)', '', table(['Project', 'Package', 'Suggested replacement'], abandonedRows), ''] : []),
  ].join('\n');
  return { md, total: rowsAll.length, detail: `${rowsAll.length} advisories (${countText(countBy(rowsAll))}) in ${audited} of ${projects.length} project(s), ${abandonedRows.length} abandoned package(s)` };
};

// OSV-Scanner: one row per vulnerability group (aliases of the same issue are merged)
const cvssLabel = (score, related = []) => {
  const n = parseFloat(score);
  if (!isNaN(n) && n > 0) {
    if (n >= 9) return 'CRITICAL';
    if (n >= 7) return 'HIGH';
    if (n >= 4) return 'MEDIUM';
    return 'LOW';
  }
  for (const v of related) {
    const dbSev = v && v.database_specific && v.database_specific.severity;
    if (dbSev && SEV[String(dbSev).toUpperCase()]) return String(dbSev).toUpperCase();
  }
  return 'UNKNOWN';
};

const buildOsv = () => {
  const status = env.STATUS_OSV;
  if (status.startsWith('skipped')) return { md: null, total: null, detail: status };
  const data = readJson('osv-scanner.json');
  if (!data || !data.results) return { md: unavailable('OSV-Scanner', status), total: null, detail: 'n/a' };
  const byKey = new Map();
  const vulnerablePackages = new Set();
  for (const result of data.results) {
    const source = relPath((result.source && result.source.path) || '');
    // "lockfile" = package listed in the scanned file; other types come from transitive resolution
    const origin = result.source && result.source.type === 'lockfile' ? 'declared' : 'transitive';
    for (const p of result.packages || []) {
      const pkg = p.package || {};
      const vulns = p.vulnerabilities || [];
      const groups = p.groups && p.groups.length ? p.groups : vulns.map((v) => ({ ids: [v.id], aliases: v.aliases || [] }));
      for (const g of groups) {
        const related = vulns.filter((v) => (g.ids || []).includes(v.id));
        const fixed = new Set();
        for (const v of related) {
          for (const a of v.affected || []) {
            if (!a.package || String(a.package.name).toLowerCase() !== String(pkg.name).toLowerCase()) continue;
            for (const r of a.ranges || []) for (const e of r.events || []) if (e.fixed) fixed.add(e.fixed);
          }
        }
        const ids = [...new Set([...(g.aliases || []).filter((a) => a.startsWith('CVE-')), ...(g.ids || [])])];
        const allAliases = extractAliases(g.ids, g.aliases, related.map((v) => [v.id, v.aliases]));
        const primaryRule = allAliases.find((a) => a.startsWith('CVE-')) || ids[0] || 'OSV-UNKNOWN';
        const title = (related.find((v) => v.summary) || related[0] || {}).summary || (related[0] && related[0].details) || primaryRule;
        const pkgKey = `${pkg.ecosystem}:${pkg.name}@${pkg.version}`;
        vulnerablePackages.add(pkgKey);
        // The transitive tree repeats declared packages: keep one row, preferring "declared"
        const key = `${source}|${pkgKey}|${ids.join(',')}`;
        if (byKey.has(key) && origin === 'transitive') continue;
        const nativeSev = cvssLabel(g.max_severity, related);
        const fixedText = fixed.size ? [...fixed].join(', ') : null;
        byKey.set(key, {
          row: [nativeSev, ids.join(', '), pkg.ecosystem, pkg.name, pkg.version, fixedText || '-', `${source} (${origin})`, title],
          finding: {
            source,
            pkgName: pkg.name || '',
            primaryRule,
            nativeSev,
            installed: pkg.version || null,
            fixed: fixedText,
            title,
            aliases: allAliases,
          },
        });
      }
    }
  }
  const entries = [...byKey.values()];
  entries
    .map((e) => e.finding)
    .sort((a, b) => a.source.localeCompare(b.source) || a.pkgName.localeCompare(b.pkgName) || a.primaryRule.localeCompare(b.primaryRule))
    .forEach((f) => addFinding([f.source, f.pkgName, f.primaryRule], {
      tool: 'osv-scanner',
      scope: 'worktree',
      native_severity: f.nativeSev,
      rule: f.primaryRule,
      file: f.source,
      line: null,
      title: f.title,
      package: f.pkgName || null,
      installed: f.installed,
      fixed: f.fixed,
      aliases: f.aliases,
    }));
  const rows = entries.map((e) => e.row).sort(bySeverity);
  const counts = countText(countBy(rows));
  const md = [
    '# OSV-Scanner', '',
    `- Vulnerabilities: ${rows.length} (${counts})`,
    `- Vulnerable packages: ${vulnerablePackages.size}`,
    '- Severity is derived from the highest CVSS score or advisory severity of each vulnerability.',
    '- Origin: "declared" = listed in the scanned file; "transitive" = resolved dependency of a declared package.', '',
    table(['Severity', 'ID', 'Ecosystem', 'Package', 'Version', 'Fixed in', 'Source (origin)', 'Title'], rows), '',
  ].join('\n');
  return { md, total: rows.length, detail: `${rows.length} vulnerabilities (${counts}) in ${vulnerablePackages.size} packages` };
};

// Hadolint: Dockerfile lint findings
const buildHadolint = () => {
  const status = env.STATUS_HADOLINT || 'not-applicable';
  if (status.startsWith('skipped')) return { md: null, total: null, detail: status };
  const data = readJson('hadolint.json');
  if (!Array.isArray(data)) return { md: unavailable('Hadolint', status), total: null, detail: 'n/a' };
  [...data]
    .sort(byFileLine((f) => relPath(f.file), (f) => f.line, (f) => f.code))
    .forEach((f) => addFinding([relPath(f.file), f.code], {
      tool: 'hadolint',
      scope: 'worktree',
      native_severity: String(f.level || 'UNKNOWN').toUpperCase(),
      rule: f.code,
      file: relPath(f.file),
      line: f.line || null,
      title: f.message || f.code,
    }));
  const rows = data.map((f) => [String(f.level || 'UNKNOWN').toUpperCase(), f.code, relPath(f.file), f.line, f.message]).sort(bySeverity);
  const counts = countText(countBy(rows));
  const md = [
    '# Hadolint', '',
    `- Dockerfiles scanned: ${env.DOCKERFILE_COUNT}`,
    `- Findings: ${rows.length} (${counts})`,
    '- Rule docs: DLxxxx at https://github.com/hadolint/hadolint/wiki, SCxxxx at https://www.shellcheck.net/wiki/', '',
    table(['Level', 'Rule', 'File', 'Line', 'Message'], rows), '',
  ].join('\n');
  return { md, total: rows.length, detail: `${rows.length} findings (${counts}) in ${env.DOCKERFILE_COUNT} Dockerfile(s)` };
};

const tools = [
  { id: 'trivy', name: 'Trivy', file: 'trivy.md', status: String(env.STATUS_TRIVY || '').startsWith('skipped') ? 'skipped' : env.STATUS_TRIVY, result: buildTrivy() },
  { id: 'gitleaks', name: 'Gitleaks', file: 'gitleaks.md', status: String(env.STATUS_GITLEAKS || '').startsWith('skipped') ? 'skipped' : env.STATUS_GITLEAKS, result: buildGitleaks() },
  { id: 'semgrep', name: 'Semgrep', file: 'semgrep.md', status: String(env.STATUS_SEMGREP || '').startsWith('skipped') ? 'skipped' : env.STATUS_SEMGREP, result: buildSemgrep() },
];
// npm audit / composer audit only appear for Node.js / PHP projects ("not-applicable" otherwise)
if (env.STATUS_NPM !== 'not-applicable') {
  tools.push({ id: 'npm-audit', name: 'npm audit', file: 'npm-audit.md', status: env.STATUS_NPM.startsWith('skipped') ? 'skipped' : env.STATUS_NPM, result: buildNpmAudit() });
}
env.STATUS_COMPOSER = env.STATUS_COMPOSER || 'not-applicable';
if (env.STATUS_COMPOSER !== 'not-applicable') {
  tools.push({ id: 'composer-audit', name: 'composer audit', file: 'composer-audit.md', status: env.STATUS_COMPOSER.startsWith('skipped') ? 'skipped' : env.STATUS_COMPOSER, result: buildComposerAudit() });
}
// OSV-Scanner and Hadolint only appear when the repo has something they can analyze
if (env.STATUS_OSV !== 'not-applicable') {
  tools.push({ id: 'osv-scanner', name: 'OSV-Scanner', file: 'osv-scanner.md', status: env.STATUS_OSV.startsWith('skipped') ? 'skipped' : env.STATUS_OSV, result: buildOsv() });
}
if (env.STATUS_HADOLINT !== 'not-applicable') {
  tools.push({ id: 'hadolint', name: 'Hadolint', file: 'hadolint.md', status: String(env.STATUS_HADOLINT || '').startsWith('skipped') ? 'skipped' : env.STATUS_HADOLINT, result: buildHadolint() });
}
for (const tool of tools) if (tool.result.md) fs.writeFileSync(`/out/${tool.file}`, tool.result.md);

const DEDUPED = deduplicateFindings(FINDINGS);
const deduplicatedCount = Math.max(0, FINDINGS.length - DEDUPED.length);

const summary = [
  `# Security scan: ${env.REPO_NAME}`, '',
  '| | |', '|---|---|',
  `| Branch | ${cell(env.BRANCH)} |`,
  `| Commit | ${cell(env.COMMIT)} |`,
  `| Uncommitted changes | ${cell(env.DIRTY)} |`,
  `| Scanned at | ${cell(env.SCANNED_AT)} |`,
  `| Unique findings | ${DEDUPED.length}${deduplicatedCount > 0 ? ` (${deduplicatedCount} duplicate CVE(s) merged across scanners)` : ''} |`, '',
  '## Results', '',
  table(['Tool', 'Status', 'Findings', 'Report'], tools.map((t) => [t.name, t.status, t.result.detail, t.result.md ? `[${t.file}](./${t.file})` : '-'])), '',
  '## Notes', '',
  '- Trivy and Semgrep scan the working tree as it is on disk (includes uncommitted changes).',
  '- Gitleaks also scans the git history of the current branch; secret values are redacted.',
  '- npm audit runs for every Node.js project (root and subfolders) that has its own lockfile; workspaces covered by a parent lockfile are listed as covered.',
  '- composer audit runs for every PHP project (root and subfolders) that has a composer.lock; vendor/ is never scanned.',
  '- OSV-Scanner runs only when Python manifests, Composer lockfiles or Node.js lockfiles exist (queries osv.dev, no account needed).',
  '- Hadolint runs only when Dockerfiles / Containerfiles exist.',
  '- Overlapping CVEs/GHSAs reported for the same package across Trivy, OSV-Scanner, composer audit and npm audit are merged in `summary.json`.',
  '- test/, tests/, fixtures/ and examples/ folders are scanned like any other folder.',
  '- Raw JSON output and logs are in `raw/`.', '',
].join('\n');
fs.writeFileSync('/out/summary.md', summary);

const bySev = DEDUPED.reduce(
  (acc, f) => ((acc[f.severity] = (acc[f.severity] || 0) + 1), acc),
  { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 }
);
fs.writeFileSync('/out/summary.json', JSON.stringify({
  schema_version: 1,
  generator: { name: 'security-scan.sh', version: env.SCRIPT_VERSION || '1.3.0' },
  repo: {
    name: env.REPO_NAME,
    branch: env.BRANCH,
    commit: env.COMMIT,
    dirty: env.DIRTY === 'yes',
  },
  scanned_at: env.SCANNED_AT,
  scanned_at_iso: env.SCANNED_AT_ISO,
  tools: tools.map((t) => ({
    id: t.id,
    label: t.name,
    status: t.status,
    report: t.result.md ? t.file : null,
    total: String(t.status || '').startsWith('failed') ? null : (t.result.total ?? null),
  })),
  totals: {
    findings: DEDUPED.length,
    raw_findings: FINDINGS.length,
    deduplicated: deduplicatedCount,
    by_severity: bySev,
  },
  findings: DEDUPED,
}, null, 2) + '\n');
NODEJS
docker run --rm --label "$SCAN_LABEL" \
  -e SCRIPT_VERSION="$SCRIPT_VERSION" -e SCANNED_AT_ISO="$SCANNED_AT_ISO" \
  -e REPO_NAME="$REPO_NAME" -e BRANCH="$BRANCH" -e COMMIT="$COMMIT" -e DIRTY="$DIRTY" -e SCANNED_AT="$SCANNED_AT" \
  -e STATUS_TRIVY="$STATUS_TRIVY" -e STATUS_GITLEAKS="$STATUS_GITLEAKS" -e STATUS_SEMGREP="$STATUS_SEMGREP" -e STATUS_NPM="$STATUS_NPM" \
  -e STATUS_OSV="$STATUS_OSV" -e STATUS_HADOLINT="$STATUS_HADOLINT" -e STATUS_COMPOSER="$STATUS_COMPOSER" -e DOCKERFILE_COUNT="${#DOCKERFILES[@]}" \
  -v "$OUT_DIR:/out" "$NODE_IMAGE" node /out/raw/to-markdown.js 2>>"$LOG_FILE" \
  || log "  WARNING: could not build the Markdown reports, raw JSON is still available in raw/"
rm -f "$RAW_DIR/to-markdown.js"

# Lets an orchestrator know where the results are, without parsing logs.
[ -n "${SECURITY_SCAN_RESULT_FILE:-}" ] && printf '%s\n' "$OUT_DIR" > "$SECURITY_SCAN_RESULT_FILE"

# --- 12) Final summary ---------------------------------------------------------
# Exit code 1 if any tool failed ("skipped" and "not-applicable" are not failures).
log "=== Done. Open $OUT_DIR/summary.md ==="
case "$STATUS_TRIVY|$STATUS_GITLEAKS|$STATUS_SEMGREP|$STATUS_NPM|$STATUS_COMPOSER|$STATUS_OSV|$STATUS_HADOLINT" in *failed*) exit 1 ;; esac
