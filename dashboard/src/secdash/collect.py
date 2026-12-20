"""Motor de indexación (secdash collect): construye index.json y calcula hallazgos nuevos y corregidos."""

from __future__ import annotations

from datetime import datetime
from pathlib import Path

from secdash import SCHEMA_VERSION
from secdash.models import (
    FindingBrief,
    RepoIndexEntry,
    RepoRunStatus,
    RunIndex,
    RunKind,
    RunTotals,
    SeverityLevel,
)
from secdash.store import (
    format_run_id_iso,
    list_runs,
    load_summary,
    read_index,
    read_run_meta,
    read_tsv,
    serialize_index,
    write_json_atomic,
)


def _empty_sev() -> dict[SeverityLevel, int]:
    return {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}


def _find_previous_repo_entry(
    previous_indices: list[RunIndex],
    repo_id: str,
    repo_path: str,
) -> tuple[str, RepoIndexEntry] | None:
    """Busca de la corrida más reciente a la más antigua la última entrada escaneada del mismo repo."""
    norm_target_path = repo_path.rstrip("/").lower()
    for prev_idx in previous_indices:
        for entry in prev_idx.repos:
            same_id = entry.repo_id == repo_id
            same_path = bool(norm_target_path) and entry.path.rstrip("/").lower() == norm_target_path
            if (same_id or same_path) and entry.status in ("ok", "partial") and entry.branch is not None:
                return prev_idx.run_id, entry
    return None


def _format_summary_line(totals: RunTotals, kind: RunKind) -> str:
    if kind == "partial" and totals.repos == 1:
        parts = [
            f"1 repo escaneado ({totals.findings} hallazgos)",
            f"+{totals.new} nuevos",
            f"-{totals.fixed} corregidos",
        ]
        if totals.failed:
            parts.append("con errores")
        return " · ".join(parts)

    repo_word = "repo" if totals.repos == 1 else "repos"
    new_word = "nuevo" if totals.new == 1 else "nuevos"
    fixed_word = "corregido" if totals.fixed == 1 else "corregidos"
    parts = [
        f"{totals.repos} {repo_word}",
        f"{totals.with_findings} con hallazgos",
        f"{totals.new} {new_word}",
        f"{totals.fixed} {fixed_word}",
    ]
    if totals.failed > 0:
        fail_word = "falló" if totals.failed == 1 else "fallaron"
        parts.append(f"{totals.failed} {fail_word}")
    return " · ".join(parts)


def collect_run(home: Path, run_id: str, kind: RunKind = "full") -> tuple[RunIndex, str]:
    """Genera ~/.secdash/runs/<run_id>/index.json comparando contra corridas previas."""
    run_dir = home / "runs" / run_id
    if not run_dir.is_dir():
        raise FileNotFoundError(f"No existe el directorio de ejecución: {run_dir}")

    meta = read_run_meta(run_dir)
    started_at = meta.get("STARTED_AT") or format_run_id_iso(run_id)
    finished_at = meta.get("FINISHED_AT") or datetime.now().astimezone().strftime("%Y-%m-%dT%H:%M:%S%z")

    rows = read_tsv(run_dir)

    # Cargar índices anteriores (run_id < actual) de más reciente a más antiguo
    prior_run_ids = [rid for rid in reversed(list_runs(home)) if rid < run_id]
    previous_indices: list[RunIndex] = []
    for rid in prior_run_ids:
        idx = read_index(home, rid)
        if idx is not None:
            previous_indices.append(idx)

    totals = RunTotals(repos=len(rows))
    entries: list[RepoIndexEntry] = []

    for row in rows:
        if row.status == "skipped":
            entries.append(
                RepoIndexEntry(
                    repo_id=row.repo_id,
                    name=row.name,
                    path=row.host_path,
                    status="skipped",
                    exit_code=row.exit_code,
                    duration_s=row.duration_s,
                    out_dir="",
                    log=row.log,
                    by_severity=_empty_sev(),
                )
            )
            continue

        scan, err = load_summary(row.out_dir) if row.out_dir else (None, "missing")

        if err == "incompatible_schema":
            status_val: RepoRunStatus = "incompatible_schema"
            totals.failed += 1
        elif row.status == "timeout":
            status_val = "timeout"
            totals.failed += 1
        elif row.status == "failed" or scan is None:
            status_val = "failed"
            totals.failed += 1
        elif row.status == "partial":
            status_val = "partial"
            totals.scanned += 1
            totals.failed += 1
        else:
            status_val = "ok"
            totals.scanned += 1

        if scan is None:
            entries.append(
                RepoIndexEntry(
                    repo_id=row.repo_id,
                    name=row.name,
                    path=row.host_path,
                    status=status_val,
                    exit_code=row.exit_code,
                    duration_s=row.duration_s,
                    out_dir=row.out_dir,
                    log=row.log,
                    by_severity=_empty_sev(),
                )
            )
            continue

        unselected_tools = {
            t.id.lower()
            for t in scan.tools
            if (t.status or "").strip().lower() == "skipped (not selected)"
        }
        briefs = [
            FindingBrief(
                id=f.id,
                tool=f.tool,
                severity=f.severity,
                rule=f.rule,
                file=f.file,
            )
            for f in scan.findings
        ]
        curr_ids = {f.id for f in scan.findings}
        prev_match = _find_previous_repo_entry(previous_indices, row.repo_id, row.host_path)

        if prev_match is not None:
            prev_run_id, prev_entry = prev_match
            prev_ids = {b.id for b in prev_entry.findings_brief}
            new_ids = [f.id for f in scan.findings if f.id not in prev_ids]
            fixed = [
                b
                for b in prev_entry.findings_brief
                if b.id not in curr_ids and b.tool.lower() not in unselected_tools
            ]
            if unselected_tools:
                preserved_briefs = [
                    b
                    for b in prev_entry.findings_brief
                    if b.id not in curr_ids and b.tool.lower() in unselected_tools
                ]
                briefs.extend(preserved_briefs)
            branch_changed = scan.branch != (prev_entry.branch or scan.branch)
            first_scan = False
        else:
            prev_run_id = None
            new_ids = []
            fixed = []
            branch_changed = False
            first_scan = True

        if scan.total_findings > 0:
            totals.with_findings += 1
        totals.findings += scan.total_findings
        totals.new += len(new_ids)
        totals.fixed += len(fixed)

        entries.append(
            RepoIndexEntry(
                repo_id=row.repo_id,
                name=row.name or scan.repo_name,
                path=row.host_path,
                status=status_val,
                exit_code=row.exit_code,
                duration_s=row.duration_s,
                out_dir=row.out_dir,
                log=row.log,
                branch=scan.branch,
                commit=scan.commit,
                dirty=scan.dirty,
                total_findings=scan.total_findings,
                by_severity=dict(scan.by_severity),
                first_scan=first_scan,
                prev_run_id=prev_run_id,
                branch_changed=branch_changed,
                new_ids=new_ids,
                fixed=fixed,
                findings_brief=briefs,
            )
        )

    index = RunIndex(
        schema_version=SCHEMA_VERSION,
        run_id=run_id,
        kind=kind,
        started_at=started_at,
        finished_at=finished_at,
        totals=totals,
        repos=entries,
    )
    write_json_atomic(run_dir / "index.json", serialize_index(index))
    return index, _format_summary_line(totals, kind)
