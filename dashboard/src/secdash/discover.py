"""Descubrimiento rápido de repositorios Git en un directorio y cruce con su estado de análisis."""

from __future__ import annotations

import fnmatch
import os
import re
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from secdash import severity
from secdash.config import normalize_host_path
from secdash.models import RepoScan, RepoState, SeverityLevel
from secdash.state import DashboardSnapshot, load_current_state
from secdash.store import format_run_id_iso, load_summary

PRUNE_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "analysis",
        "vendor",
        "dist",
        "build",
        "__pycache__",
        "$RECYCLE.BIN",
        "System Volume Information",
    }
)

_ANALYSIS_FOLDER_RE = re.compile(r"^.+_(\d{8}-\d{6})$")

DiscoveryAnalysisState = Literal[
    "analyzed",
    "analyzed_local",
    "failed",
    "unscanned",
    "ignored",
]


@dataclass(slots=True)
class DiscoveredRepo:
    """Repositorio Git encontrado al explorar un directorio desde la TUI."""

    name: str
    rel_path: str
    path: Path
    branch: str | None
    ignored: bool
    analysis_state: DiscoveryAnalysisState
    repo_id: str | None = None
    findings_count: int | None = None
    worst_severity: SeverityLevel | None = None
    last_scanned: str | None = None
    last_status: str | None = None

    @property
    def is_analyzed(self) -> bool:
        """Indica si el repositorio ya cuenta con un análisis válido (indexado o local)."""
        return self.analysis_state in ("analyzed", "analyzed_local")


def load_scanignore_patterns(secdash_home: Path) -> list[str]:
    """Lee patrones glob de ~/.secdash/scanignore omitiendo comentarios y líneas vacías."""
    ignore_file = secdash_home / "scanignore"
    if not ignore_file.is_file():
        return []
    patterns: list[str] = []
    try:
        for raw_line in ignore_file.read_text(encoding="utf-8", errors="replace").splitlines():
            pat = raw_line.replace("\r", "").strip()
            if not pat or pat.startswith("#"):
                continue
            patterns.append(pat)
    except OSError:
        return []
    return patterns


def is_repo_ignored(rel_path: str, repo_name: str, patterns: Sequence[str]) -> bool:
    """Comprueba si `rel_path` o `repo_name` coinciden con algún patrón de scanignore."""
    for pat in patterns:
        if fnmatch.fnmatchcase(rel_path, pat) or fnmatch.fnmatchcase(repo_name, pat):
            return True
    return False


def _inspect_git_repo(candidate: Path) -> tuple[bool, str | None]:
    """Determina si `candidate` es un repositorio Git raíz (excluyendo submódulos) y extrae su rama."""
    git_entry = candidate / ".git"
    try:
        if git_entry.is_dir():
            git_dir = git_entry
        elif git_entry.is_file():
            first_line = git_entry.read_text(encoding="utf-8", errors="replace").splitlines()[0].strip()
            if not first_line.lower().startswith("gitdir:"):
                return False, None
            raw_target = first_line.split(":", 1)[1].strip()
            target_path = Path(raw_target)
            if not target_path.is_absolute():
                target_path = (candidate / target_path).resolve()
            norm_parts = [part.lower() for part in target_path.parts]
            # Los submódulos apuntan a <superproject>/.git/modules/<name>; se excluyen igual que en run-all.sh
            if "modules" in norm_parts:
                return False, None
            git_dir = target_path
        else:
            return False, None

        head_file = git_dir / "HEAD"
        if not head_file.is_file():
            return False, None
        head_raw = head_file.read_text(encoding="utf-8", errors="replace").strip()
    except (OSError, IndexError):
        return False, None

    if head_raw.startswith("ref: refs/heads/"):
        return True, head_raw.removeprefix("ref: refs/heads/")
    if head_raw.startswith("ref: "):
        return True, head_raw.rsplit("/", 1)[-1]
    if head_raw:
        return True, head_raw[:8]
    return True, None


def _format_timestamp_short(raw_ts: str | None) -> str | None:
    """Normaliza timestamps ISO o 'YYYYMMDD-HHMMSS' a formato compacto 'YYYY-MM-DD HH:MM'."""
    if not raw_ts:
        return None
    text = raw_ts.strip()
    if re.match(r"^\d{8}-\d{6}$", text):
        text = format_run_id_iso(text)
    if len(text) >= 16 and text[4] == "-" and text[7] == "-" and text[10] in ("T", " "):
        return f"{text[:10]} {text[11:16]}"
    return text[:19]


def _find_latest_local_scan(repo_path: Path) -> tuple[RepoScan, str] | None:
    """Inspecciona `<repo>/analysis/<rama>_<YYYYMMDD-HHMMSS>/summary.json` de más reciente a más antiguo."""
    analysis_dir = repo_path / "analysis"
    if not analysis_dir.is_dir():
        return None

    candidates: list[tuple[str, Path]] = []
    try:
        for child in analysis_dir.iterdir():
            if not child.is_dir():
                continue
            match = _ANALYSIS_FOLDER_RE.match(child.name)
            if match:
                candidates.append((match.group(1), child))
    except OSError:
        return None

    candidates.sort(key=lambda item: item[0], reverse=True)
    for ts_token, folder in candidates:
        scan, err = load_summary(folder)
        if err is None and scan is not None:
            ts_label = _format_timestamp_short(scan.scanned_at_iso or scan.scanned_at or ts_token) or ts_token
            return scan, ts_label
    return None


def _extract_indexed_timestamp(rs: RepoState, snapshot: DashboardSnapshot) -> str | None:
    if rs.scan is not None:
        ts = _format_timestamp_short(rs.scan.scanned_at_iso or rs.scan.scanned_at)
        if ts:
            return ts
    if rs.entry.out_dir:
        match = _ANALYSIS_FOLDER_RE.match(Path(rs.entry.out_dir).name)
        if match:
            ts = _format_timestamp_short(match.group(1))
            if ts:
                return ts
    fallback_run = snapshot.latest_run_id or (snapshot.base_run.run_id if snapshot.base_run else None)
    return _format_timestamp_short(fallback_run)


def _walk_git_repos(root_dir: Path, max_depth: int) -> list[tuple[Path, str | None]]:
    """Recorre `root_dir` hasta `max_depth` niveles devolviendo `(repo_path, branch)`."""
    found: dict[str, tuple[Path, str | None]] = {}

    def _visit(current: Path, depth: int) -> None:
        is_repo, branch = _inspect_git_repo(current)
        if is_repo:
            norm = Path(normalize_host_path(current))
            found[norm.as_posix().rstrip("/").lower()] = (norm, branch)

        if depth >= max_depth:
            return

        try:
            with os.scandir(current) as it:
                subdirs = [
                    Path(entry.path)
                    for entry in it
                    if entry.is_dir(follow_symlinks=False)
                    and entry.name not in PRUNE_DIR_NAMES
                    and not entry.name.startswith(".")
                ]
        except OSError:
            return

        subdirs.sort(key=lambda p: p.name.lower())
        for sub in subdirs:
            _visit(sub, depth + 1)

    _visit(root_dir, 0)
    return list(found.values())


def discover_repositories(
    root_dir: Path,
    *,
    secdash_home: Path,
    snapshot: DashboardSnapshot | None = None,
    max_depth: int = 3,
) -> list[DiscoveredRepo]:
    """Descubre los repositorios Git dentro de `root_dir` e indica si fueron analizados o no."""
    norm_root_str = normalize_host_path(root_dir)
    if not norm_root_str:
        return []
    resolved_root = Path(norm_root_str)
    if not resolved_root.is_dir():
        return []

    snap = snapshot if snapshot is not None else load_current_state(secdash_home)
    patterns = load_scanignore_patterns(secdash_home)

    indexed_by_path: dict[str, RepoState] = {}
    for rs in snap.repos:
        if rs.entry.path:
            key = normalize_host_path(rs.entry.path).rstrip("/").lower()
            indexed_by_path[key] = rs

    root_posix = resolved_root.as_posix().rstrip("/")
    raw_repos = _walk_git_repos(resolved_root, max(1, max_depth))

    results: list[DiscoveredRepo] = []
    for repo_path, git_branch in raw_repos:
        repo_posix = repo_path.as_posix().rstrip("/")
        if repo_posix.lower() == root_posix.lower():
            rel_path = repo_path.name
        elif repo_posix.lower().startswith(root_posix.lower() + "/"):
            rel_path = repo_posix[len(root_posix) + 1 :]
        else:
            rel_path = repo_path.name

        ignored = is_repo_ignored(rel_path, repo_path.name, patterns)
        indexed_rs = indexed_by_path.get(repo_posix.lower())

        if indexed_rs is not None and indexed_rs.entry.status in ("ok", "partial"):
            vis_count = len(indexed_rs.visible_findings)
            worst_sev = severity.worst(f.severity for f in indexed_rs.visible_findings)
            results.append(
                DiscoveredRepo(
                    name=indexed_rs.entry.name or repo_path.name,
                    rel_path=rel_path,
                    path=repo_path,
                    branch=git_branch or indexed_rs.entry.branch,
                    ignored=ignored,
                    analysis_state="analyzed",
                    repo_id=indexed_rs.entry.repo_id,
                    findings_count=vis_count,
                    worst_severity=worst_sev,
                    last_scanned=_extract_indexed_timestamp(indexed_rs, snap),
                    last_status=indexed_rs.entry.status,
                )
            )
            continue

        if indexed_rs is not None and indexed_rs.entry.status in ("failed", "timeout", "incompatible_schema"):
            results.append(
                DiscoveredRepo(
                    name=indexed_rs.entry.name or repo_path.name,
                    rel_path=rel_path,
                    path=repo_path,
                    branch=git_branch or indexed_rs.entry.branch,
                    ignored=ignored,
                    analysis_state="failed",
                    repo_id=indexed_rs.entry.repo_id,
                    findings_count=None,
                    worst_severity=None,
                    last_scanned=_extract_indexed_timestamp(indexed_rs, snap),
                    last_status=indexed_rs.entry.status,
                )
            )
            continue

        local_match = _find_latest_local_scan(repo_path)
        if local_match is not None:
            local_scan, local_ts = local_match
            worst_local = severity.worst(f.severity for f in local_scan.findings)
            results.append(
                DiscoveredRepo(
                    name=repo_path.name,
                    rel_path=rel_path,
                    path=repo_path,
                    branch=git_branch or local_scan.branch,
                    ignored=ignored,
                    analysis_state="analyzed_local",
                    repo_id=indexed_rs.entry.repo_id if indexed_rs else None,
                    findings_count=local_scan.total_findings,
                    worst_severity=worst_local,
                    last_scanned=local_ts,
                    last_status="local",
                )
            )
            continue

        results.append(
            DiscoveredRepo(
                name=repo_path.name,
                rel_path=rel_path,
                path=repo_path,
                branch=git_branch,
                ignored=ignored,
                analysis_state="ignored" if ignored else "unscanned",
                repo_id=indexed_rs.entry.repo_id if indexed_rs else None,
            )
        )

    results.sort(key=lambda item: item.rel_path.lower())
    return results
