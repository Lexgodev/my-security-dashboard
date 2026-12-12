"""Acciones interactivas de la TUI: abrir en editor, copiar referencia y re-escanear un repositorio."""

from __future__ import annotations

import io
import os
import shlex
import shutil
import subprocess
from collections.abc import Callable, Sequence
from pathlib import Path

from secdash.config import (
    ALL_SCANNER_TOOL_IDS,
    SecDashConfig,
    find_project_root,
    normalize_host_path,
    resolve_git_bash,
)
from secdash.models import Finding


def _resolve_target_file(repo_path: Path, finding: Finding) -> tuple[Path, str, int]:
    rel = (finding.file or "package-lock.json").removeprefix("/src/").removeprefix("./")
    line = finding.line if finding.line and finding.line > 0 else 1
    return repo_path / rel, rel, line


def build_copy_reference(repo_path: Path, finding: Finding) -> str:
    """Construye `archivo:línea` o el comando `git show` si es un hallazgo del historial borrado."""
    norm_repo = Path(normalize_host_path(repo_path))
    target_path, rel, line = _resolve_target_file(norm_repo, finding)
    if finding.scope == "history" and finding.commit and not target_path.is_file():
        return f'git -C "{norm_repo.as_posix()}" show {finding.commit}:{rel}'
    return f"{rel}:{line}"


def open_in_editor(
    repo_path: Path,
    finding: Finding,
    config: SecDashConfig,
) -> tuple[bool, str, str | None]:
    """Abre el hallazgo en el editor configurado.

    Devuelve `(opened, status_message, clipboard_fallback)`.
    """
    norm_repo = Path(normalize_host_path(repo_path))
    target_path, rel, line = _resolve_target_file(norm_repo, finding)

    if finding.scope == "history" and not target_path.is_file():
        commit_ref = finding.commit or "HEAD"
        git_cmd = f'git -C "{norm_repo.as_posix()}" show {commit_ref}:{rel}'
        return (
            False,
            f"El archivo histórico ya no existe en disco; se copió `{git_cmd}` al portapapeles.",
            git_cmd,
        )

    if not target_path.exists():
        return False, f"No se encontró el archivo en disco: {target_path.as_posix()}", None

    template = config.editor_cmd or 'code -g "{path}:{line}"'
    formatted = template.format(path=target_path.as_posix(), line=line)
    try:
        argv = shlex.split(formatted, posix=True)
    except ValueError as exc:
        return False, f"EDITOR_CMD inválido ({exc})", None

    if not argv:
        return False, "EDITOR_CMD está vacío.", None

    executable = shutil.which(argv[0])
    if not executable:
        return False, f"No se encontró el editor '{argv[0]}' en el PATH.", None

    argv[0] = executable
    popen_kwargs: dict[str, object] = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
    }
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    try:
        subprocess.Popen(argv, **popen_kwargs)  # type: ignore[arg-type]
    except OSError as exc:
        return False, f"No se pudo lanzar el editor: {exc}", None

    return True, f"Abierto en editor: {rel}:{line}", None


def run_repo_rescan(
    repo_path: Path,
    config: SecDashConfig,
    on_line: Callable[[str], None] | None = None,
    run_all_script: Path | None = None,
    tools: Sequence[str] | None = None,
) -> int:
    """Ejecuta `bin/run-all.sh --only <repo> --no-pull --no-notify` transmitiendo cada línea."""
    script_path = run_all_script if run_all_script is not None else (find_project_root() / "bin" / "run-all.sh")
    if not script_path.is_file():
        if on_line:
            on_line(f"ERROR: No se encontró el script orquestador en {script_path}")
        return 2

    bash_exe = resolve_git_bash(config.bash_path)
    norm_repo = Path(normalize_host_path(repo_path))

    env = os.environ.copy()
    env["SECDASH_HOME"] = config.home.as_posix()
    env["MSYS_NO_PATHCONV"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"

    cmd = [
        bash_exe,
        script_path.as_posix(),
        "--only",
        norm_repo.as_posix(),
        "--no-pull",
        "--no-notify",
    ]
    selected_tools = [t.strip() for t in (tools or ()) if t and t.strip()]
    if selected_tools and set(selected_tools) != set(ALL_SCANNER_TOOL_IDS):
        cmd.extend(["--tools", ",".join(dict.fromkeys(selected_tools))])

    popen_kwargs: dict[str, object] = {}
    if os.name == "nt":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=env,
            **popen_kwargs,  # type: ignore[arg-type]
        )
    except OSError as exc:
        if on_line:
            on_line(f"ERROR al iniciar Git Bash ({bash_exe}): {exc}")
        return 2

    assert proc.stdout is not None
    with io.TextIOWrapper(proc.stdout, encoding="utf-8", errors="replace") as stream:
        for raw_line in stream:
            if on_line is not None:
                on_line(raw_line.rstrip("\r\n"))

    return proc.wait()
