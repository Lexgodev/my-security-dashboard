"""Construcción del estado vivo (current_state) fusionando latest-full + corridas partial + triage."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from secdash import severity
from secdash.models import (
    Finding,
    RepoIndexEntry,
    RepoState,
    RunIndex,
    RunTotals,
    SeverityLevel,
    TriageEntry,
)
from secdash.store import (
    is_scan_locked,
    list_runs,
    load_summary,
    load_triage,
    read_index,
    read_pointer,
)


@dataclass(slots=True)
class DashboardSnapshot:
    """Instantánea consolidada lista para renderizar en `secdash status` o en la TUI."""

    base_run: RunIndex | None = None
    latest_run_id: str | None = None
    repos: list[RepoState] = field(default_factory=list)
    totals: RunTotals = field(default_factory=RunTotals)
    by_severity: dict[SeverityLevel, int] = field(
        default_factory=lambda: {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
    )
    scan_in_progress: bool = False


def _reconstruct_findings_from_brief(entry: RepoIndexEntry) -> list[Finding]:
    """Reconstruye objetos Finding ligeros desde findings_brief si la carpeta analysis/ fue limpiada."""
    return [
        Finding(
            id=b.id,
            tool=b.tool,
            scope="worktree",
            severity=b.severity,
            native_severity=b.severity,
            rule=b.rule,
            file=b.file,
            line=None,
            title="(Reporte detallado limpiado; metadatos conservados en el índice)",
        )
        for b in entry.findings_brief
    ]


def _repo_sort_key(repo_state: RepoState) -> tuple[int, int, int, int, str]:
    """Ordena: fallidos/timeout primero -> severidad más alta -> nuevos -> total -> alfabético."""
    st = repo_state.entry.status
    if st in ("failed", "timeout", "incompatible_schema", "partial"):
        status_bucket = 0
    elif st == "skipped":
        status_bucket = 2
    else:
        status_bucket = 1

    worst_sev = severity.worst(f.severity for f in repo_state.visible_findings)
    sev_rank = severity.rank(worst_sev) if worst_sev is not None else len(severity.ORDER) + 1

    new_set = set(repo_state.entry.new_ids)
    visible_new_count = sum(1 for f in repo_state.visible_findings if f.id in new_set)

    return (
        status_bucket,
        sev_rank,
        -visible_new_count,
        -len(repo_state.visible_findings),
        repo_state.entry.name.lower(),
    )


def _resolve_base_runs(home: Path, all_runs: list[str]) -> tuple[RunIndex | None, RunIndex | None]:
    """Devuelve `(merge_base, display_base)`.

    Si existe una corrida `full`, ambas apuntan a ella y encima se superponen los `partial` posteriores.
    Si solo existen corridas `partial`, `merge_base` es la primera `partial` (para acumular todos los
    repositorios escaneados individualmente) y `display_base` es la más reciente.
    """
    full_ptr = read_pointer(home, "latest-full")
    if full_ptr:
        idx = read_index(home, full_ptr)
        if idx is not None:
            return idx, idx

    earliest_partial: RunIndex | None = None
    latest_partial: RunIndex | None = None
    for rid in reversed(all_runs):
        idx = read_index(home, rid)
        if idx is None:
            continue
        if idx.kind == "full":
            return idx, idx
        if latest_partial is None:
            latest_partial = idx
        earliest_partial = idx
    return earliest_partial, latest_partial


def load_current_state(home: Path) -> DashboardSnapshot:
    """Une el último escaneo completo con re-escaneos parciales posteriores y aplica triage."""
    all_runs = list_runs(home)
    locked = is_scan_locked(home)
    latest_ptr = read_pointer(home, "latest") or (all_runs[-1] if all_runs else None)

    merge_base, display_base = _resolve_base_runs(home, all_runs)
    if merge_base is None or display_base is None:
        return DashboardSnapshot(base_run=None, latest_run_id=latest_ptr, scan_in_progress=locked)

    # Superponer ejecuciones partial posteriores a merge_base
    merged_by_id: dict[str, RepoIndexEntry] = {entry.repo_id: entry for entry in merge_base.repos}
    path_to_id: dict[str, str] = {
        entry.path.rstrip("/").lower(): entry.repo_id for entry in merge_base.repos if entry.path
    }

    for rid in all_runs:
        if rid <= merge_base.run_id:
            continue
        partial_idx = read_index(home, rid)
        if partial_idx is None:
            continue
        for p_entry in partial_idx.repos:
            target_id = p_entry.repo_id
            norm_path = p_entry.path.rstrip("/").lower()
            if target_id not in merged_by_id and norm_path in path_to_id:
                target_id = path_to_id[norm_path]
                p_entry.repo_id = target_id
            elif norm_path:
                path_to_id[norm_path] = target_id
            merged_by_id[target_id] = p_entry

    triage_map = load_triage(home)
    repo_states: list[RepoState] = []
    agg_totals = RunTotals(repos=len(merged_by_id))
    agg_by_sev: dict[SeverityLevel, int] = {
        "CRITICAL": 0,
        "HIGH": 0,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0,
    }

    for repo_id, entry in merged_by_id.items():
        scan = None
        if entry.out_dir and entry.status in ("ok", "partial"):
            loaded_scan, err = load_summary(entry.out_dir)
            if err == "incompatible_schema":
                entry.status = "incompatible_schema"
            else:
                scan = loaded_scan

        all_findings: list[Finding]
        if scan is not None:
            all_findings = list(scan.findings)
        elif entry.findings_brief:
            all_findings = _reconstruct_findings_from_brief(entry)
        else:
            all_findings = []

        repo_triage: dict[str, TriageEntry] = {}
        visible: list[Finding] = []
        hidden: list[Finding] = []

        for finding in all_findings:
            t_key = f"{repo_id}:{finding.id}"
            t_entry = triage_map.get(t_key)
            if t_entry is not None:
                repo_triage[finding.id] = t_entry
                hidden.append(finding)
            else:
                visible.append(finding)
                agg_by_sev[finding.severity] += 1

        if entry.status in ("ok", "partial"):
            agg_totals.scanned += 1
        if entry.status in ("failed", "timeout", "incompatible_schema", "partial"):
            agg_totals.failed += 1
        if len(visible) > 0:
            agg_totals.with_findings += 1

        new_set = set(entry.new_ids)
        visible_new = sum(1 for f in visible if f.id in new_set)
        agg_totals.findings += len(visible)
        agg_totals.new += visible_new
        agg_totals.fixed += len(entry.fixed)

        repo_states.append(
            RepoState(
                entry=entry,
                scan=scan,
                visible_findings=visible,
                hidden_findings=hidden,
                triage_by_id=repo_triage,
            )
        )

    repo_states.sort(key=_repo_sort_key)

    return DashboardSnapshot(
        base_run=display_base,
        latest_run_id=latest_ptr or display_base.run_id,
        repos=repo_states,
        totals=agg_totals,
        by_severity=agg_by_sev,
        scan_in_progress=locked,
    )


def load_run_history(home: Path, limit: int = 30) -> list[RunIndex]:
    """Devuelve las últimas corridas completas (o todas si aún no hay completas) ordenadas cronológicamente."""
    all_runs = list_runs(home)
    full_runs: list[RunIndex] = []
    any_runs: list[RunIndex] = []
    for rid in all_runs:
        idx = read_index(home, rid)
        if idx is None:
            continue
        any_runs.append(idx)
        if idx.kind == "full":
            full_runs.append(idx)
    chosen = full_runs if full_runs else any_runs
    return chosen[-limit:]
