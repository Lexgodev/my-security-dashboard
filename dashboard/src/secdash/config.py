"""Carga de configuración desde ~/.secdash/config y resolución multiplataforma de rutas y Git Bash."""

from __future__ import annotations

import os
import re
import shlex
import shutil
from dataclasses import dataclass, field
from pathlib import Path

_MSYS_DRIVE_RE = re.compile(r"^/([a-zA-Z])(/.*)?$")


DEFAULT_DOCKER_IMAGES: dict[str, str] = {
    "trivy": "aquasec/trivy:latest",
    "gitleaks": "zricethezav/gitleaks:latest",
    "semgrep": "semgrep/semgrep:latest",
    "osv-scanner": "ghcr.io/google/osv-scanner:latest",
    "hadolint": "hadolint/hadolint:latest",
    "node": "node:alpine",
    "composer": "composer:latest",
}

_IMAGE_CONFIG_KEYS: dict[str, str] = {
    "TRIVY_IMAGE": "trivy",
    "GITLEAKS_IMAGE": "gitleaks",
    "SEMGREP_IMAGE": "semgrep",
    "OSV_IMAGE": "osv-scanner",
    "HADOLINT_IMAGE": "hadolint",
    "NODE_IMAGE": "node",
    "COMPOSER_IMAGE": "composer",
}

SCANNER_TOOLS: tuple[tuple[str, str, str], ...] = (
    ("trivy", "Trivy", "CVEs en lockfiles + IaC / misconfiguraciones"),
    ("gitleaks", "Gitleaks", "Secretos en historial Git y árbol actual"),
    ("semgrep", "Semgrep", "Análisis estático SAST (p/default)"),
    ("npm-audit", "npm audit", "Dependencias Node.js (si hay package.json)"),
    ("composer-audit", "composer audit", "Dependencias PHP (si hay composer.lock)"),
    ("osv-scanner", "OSV-Scanner", "Vulnerabilidades vía osv.dev (Python/Node/PHP)"),
    ("hadolint", "Hadolint", "Linter de seguridad en Dockerfiles"),
)

ALL_SCANNER_TOOL_IDS: tuple[str, ...] = tuple(tool_id for tool_id, _, _ in SCANNER_TOOLS)


@dataclass(slots=True)
class SecDashConfig:
    """Configuración compartida leída por el paquete Python."""

    home: Path
    bash_path: str = "C:/Program Files/Git/bin/bash.exe"
    editor_cmd: str = 'code -g "{path}:{line}"'
    tui_theme: str = "secops-neon"
    keep_runs: int = 90
    scan_roots: list[Path] = field(default_factory=lambda: [Path.home() / "repos"])
    max_depth: int = 3
    check_tool_updates: bool = True
    docker_images: dict[str, str] = field(default_factory=lambda: dict(DEFAULT_DOCKER_IMAGES))


def normalize_host_path(raw: str | Path) -> str:
    """Convierte rutas estilo MSYS (/c/Users/...) a formato nativo en Windows y expande ~ / $HOME."""
    text = str(raw).strip()
    if not text:
        return ""
    home_str = Path.home().as_posix()
    text = text.replace("${HOME}", home_str).replace("$HOME", home_str)
    if text.startswith("~"):
        text = str(Path(text).expanduser())
    if os.name == "nt":
        match = _MSYS_DRIVE_RE.match(text)
        if match:
            drive = match.group(1).upper()
            rest = match.group(2) or "/"
            return f"{drive}:{rest}"
        return text.replace("\\", "/")
    return text


def find_project_root() -> Path:
    """Devuelve la raíz del repositorio SecDash a partir de la ubicación del paquete."""
    # <root>/dashboard/src/secdash/config.py -> parents[3] == <root>
    return Path(__file__).resolve().parents[3]


def get_secdash_home() -> Path:
    """Devuelve el directorio de datos de SecDash (SECDASH_HOME o ~/.secdash)."""
    env_home = os.environ.get("SECDASH_HOME", "").strip()
    if env_home:
        return Path(normalize_host_path(env_home))
    return Path.home() / ".secdash"


def _strip_inline_comment(value: str) -> str:
    """Elimina comentarios al final de una línea KEY=VALUE respetando comillas simples y dobles."""
    in_single = False
    in_double = False
    for idx, ch in enumerate(value):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or value[idx - 1].isspace():
                return value[:idx].strip()
    return value.strip()


def _unquote(value: str) -> str:
    value = _strip_inline_comment(value)
    if len(value) >= 2 and ((value[0] == '"' and value[-1] == '"') or (value[0] == "'" and value[-1] == "'")):
        return value[1:-1]
    return value


def _parse_bash_array_items(raw_chunk: str) -> list[str]:
    """Extrae elementos de un fragmento dentro de `KEY=( ... )` respetando comillas y comentarios."""
    cleaned = _strip_inline_comment(raw_chunk).strip()
    if not cleaned:
        return []
    try:
        tokens = shlex.split(cleaned, posix=True)
    except ValueError:
        tokens = [tok.strip("\"'") for tok in cleaned.split() if tok.strip("\"'")]
    return [tok for tok in tokens if tok]


def load_config(home: Path | None = None) -> SecDashConfig:
    """Lee las claves escalares y SCAN_ROOTS de ~/.secdash/config limpiando CRLF."""
    resolved_home = home if home is not None else get_secdash_home()
    cfg = SecDashConfig(home=resolved_home)
    config_path = resolved_home / "config"
    if not config_path.is_file():
        _apply_env_image_overrides(cfg)
        cfg.bash_path = resolve_git_bash(None)
        return cfg

    try:
        raw_lines = config_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        _apply_env_image_overrides(cfg)
        cfg.bash_path = resolve_git_bash(None)
        return cfg

    configured_bash: str | None = None
    active_array_key: str | None = None
    parsed_scan_roots: list[Path] | None = None

    for raw_line in raw_lines:
        line = raw_line.replace("\r", "").strip()
        if not line or line.startswith("#"):
            continue
        if active_array_key is not None:
            if ")" in line:
                before_close, _ = line.split(")", 1)
                if active_array_key == "SCAN_ROOTS" and parsed_scan_roots is not None:
                    for item in _parse_bash_array_items(before_close):
                        norm = normalize_host_path(item)
                        if norm:
                            parsed_scan_roots.append(Path(norm))
                active_array_key = None
            elif active_array_key == "SCAN_ROOTS" and parsed_scan_roots is not None:
                for item in _parse_bash_array_items(line):
                    norm = normalize_host_path(item)
                    if norm:
                        parsed_scan_roots.append(Path(norm))
            continue
        if "=" not in line:
            continue

        key, raw_val = line.split("=", 1)
        key = key.strip()
        raw_val = raw_val.strip()

        # Procesar arrays de Bash como SCAN_ROOTS=( ... )
        if raw_val.startswith("("):
            inner = raw_val[1:]
            if key == "SCAN_ROOTS":
                parsed_scan_roots = []
            if ")" in inner:
                before_close, _ = inner.split(")", 1)
                if key == "SCAN_ROOTS" and parsed_scan_roots is not None:
                    for item in _parse_bash_array_items(before_close):
                        norm = normalize_host_path(item)
                        if norm:
                            parsed_scan_roots.append(Path(norm))
            else:
                if key == "SCAN_ROOTS" and parsed_scan_roots is not None:
                    for item in _parse_bash_array_items(inner):
                        norm = normalize_host_path(item)
                        if norm:
                            parsed_scan_roots.append(Path(norm))
                active_array_key = key
            continue

        val = _unquote(raw_val)
        if key == "BASH_PATH" and val:
            configured_bash = val
        elif key == "EDITOR_CMD" and val:
            cfg.editor_cmd = val
        elif key == "TUI_THEME" and val:
            cfg.tui_theme = val
        elif key == "KEEP_RUNS" and val:
            try:
                cfg.keep_runs = max(1, int(val))
            except ValueError:
                pass
        elif key == "MAX_DEPTH" and val:
            try:
                cfg.max_depth = max(1, int(val))
            except ValueError:
                pass
        elif key == "CHECK_TOOL_UPDATES" and val:
            cfg.check_tool_updates = val.strip().lower() not in ("no", "false", "0", "off")
        elif key in _IMAGE_CONFIG_KEYS and val:
            cfg.docker_images[_IMAGE_CONFIG_KEYS[key]] = val.strip()

    if parsed_scan_roots is not None:
        cfg.scan_roots = parsed_scan_roots
    _apply_env_image_overrides(cfg)
    cfg.bash_path = resolve_git_bash(configured_bash)
    return cfg


def _apply_env_image_overrides(cfg: SecDashConfig) -> None:
    """Aplica variables de entorno TRIVY_IMAGE, CHECK_TOOL_UPDATES, etc. si están definidas."""
    for env_key, tool_id in _IMAGE_CONFIG_KEYS.items():
        env_val = os.environ.get(env_key, "").strip()
        if env_val:
            cfg.docker_images[tool_id] = env_val
    env_check = os.environ.get("CHECK_TOOL_UPDATES", "").strip()
    if env_check:
        cfg.check_tool_updates = env_check.lower() not in ("no", "false", "0", "off")


def _is_wsl_bash(path_str: str) -> bool:
    lowered = path_str.replace("/", "\\").lower()
    return "\\system32\\bash.exe" in lowered or "\\windowsapps\\bash.exe" in lowered


def resolve_git_bash(configured_path: str | None = None) -> str:
    """Resuelve el ejecutable de Bash descartando System32/bash.exe (WSL) en Windows."""
    if os.name == "nt":
        candidates: list[str] = []
        if configured_path:
            candidates.append(normalize_host_path(configured_path))
        candidates.extend(
            [
                "C:/Program Files/Git/bin/bash.exe",
                "C:/Program Files/Git/usr/bin/bash.exe",
                (Path(os.environ.get("LOCALAPPDATA", "")) / "Programs/Git/bin/bash.exe").as_posix(),
            ]
        )
        which_bash = shutil.which("bash")
        if which_bash:
            candidates.append(normalize_host_path(which_bash))

        for candidate in candidates:
            if not candidate or _is_wsl_bash(candidate):
                continue
            if Path(candidate).is_file():
                return Path(candidate).as_posix()
        return "C:/Program Files/Git/bin/bash.exe"

    # macOS / Linux
    if configured_path and not configured_path.lower().endswith(".exe"):
        norm = normalize_host_path(configured_path)
        if Path(norm).is_file():
            return norm
    return shutil.which("bash") or "/bin/bash"
