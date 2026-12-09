"""Persistencia atómica y lectura tolerante a fallos de runs, run.tsv, summary.json, index.json y triage.json."""

from __future__ import annotations

import ctypes
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from secdash import SCHEMA_VERSION, severity
from secdash.config import normalize_host_path
from secdash.dedup import deduplicate_findings, extract_advisory_aliases
from secdash.models import (
    Finding,
    FindingBrief,
    FindingScope,
    RepoIndexEntry,
    RepoRunStatus,
    RepoScan,
    RunIndex,
    RunKind,
    RunTotals,
    RunTsvRow,
    SeverityLevel,
    ToolSummary,
    TriageEntry,
    TriageState,
)

_RUN_ID_RE = re.compile(r"^\d{8}-\d{6}$")


def write_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    """Escribe un archivo JSON mediante archivo temporal + os.replace atómico."""
    path.parent.mkdir(parents=True, exist_ok=True)
    serialized = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def read_pointer(home: Path, pointer_name: str) -> str | None:
    """Lee un archivo puntero (`latest` o `latest-full`) y verifica que su carpeta de corrida exista."""
    ptr_file = home / pointer_name
    if not ptr_file.is_file():
        return None
    try:
        run_id = ptr_file.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    if not run_id or not (home / "runs" / run_id).is_dir():
        return None
    return run_id


def list_runs(home: Path) -> list[str]:
    """Devuelve los run_id existentes en ~/.secdash/runs ordenados cronológicamente (ascendente)."""
    runs_dir = home / "runs"
    if not runs_dir.is_dir():
        return []
    run_ids: list[str] = []
    try:
        for child in runs_dir.iterdir():
            if child.is_dir() and _RUN_ID_RE.match(child.name):
                run_ids.append(child.name)
    except OSError:
        return []
    return sorted(run_ids)


def format_run_id_iso(run_id: str) -> str:
    """Convierte 'YYYYMMDD-HHMMSS' a cadena legible si no existe meta.env."""
    if _RUN_ID_RE.match(run_id):
        return f"{run_id[0:4]}-{run_id[4:6]}-{run_id[6:8]}T{run_id[9:11]}:{run_id[11:13]}:{run_id[13:15]}"
    return run_id


def read_run_meta(run_dir: Path) -> dict[str, str]:
    """Lee pares KEY=VALUE de <run_dir>/meta.env si existe."""
    meta: dict[str, str] = {}
    meta_file = run_dir / "meta.env"
    if not meta_file.is_file():
        return meta
    try:
        for line in meta_file.read_text(encoding="utf-8", errors="replace").splitlines():
            clean = line.replace("\r", "").strip()
            if "=" in clean and not clean.startswith("#"):
                k, v = clean.split("=", 1)
                meta[k.strip()] = v.strip()
    except OSError:
        pass
    return meta


def read_tsv(run_dir: Path) -> list[RunTsvRow]:
    """Parsea ~/.secdash/runs/<run_id>/run.tsv escrito por bin/run-all.sh."""
    tsv_path = run_dir / "run.tsv"
    if not tsv_path.is_file():
        return []
    try:
        lines = tsv_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return []

    rows: list[RunTsvRow] = []
    for idx, raw_line in enumerate(lines):
        line = raw_line.replace("\r", "")
        if not line.strip():
            continue
        parts = line.split("\t")
        if idx == 0 and parts[0] == "repo_id":
            continue
        while len(parts) < 9:
            parts.append("")
        try:
            exit_code = int(parts[5]) if parts[5].strip() else 0
        except ValueError:
            exit_code = 1
        try:
            duration_s = int(parts[6]) if parts[6].strip() else 0
        except ValueError:
            duration_s = 0

        rows.append(
            RunTsvRow(
                repo_id=parts[0].strip(),
                name=parts[1].strip(),
                rel_path=parts[2].strip(),
                host_path=normalize_host_path(parts[3].strip()),
                status=parts[4].strip() or "failed",
                exit_code=exit_code,
                duration_s=duration_s,
                out_dir=normalize_host_path(parts[7].strip()) if parts[7].strip() else "",
                log=parts[8].strip(),
            )
        )
    return rows


def _empty_sev_counts() -> dict[SeverityLevel, int]:
    return {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}


def load_summary(out_dir: str | Path) -> tuple[RepoScan | None, str | None]:
    """Carga <out_dir>/summary.json validando schema_version == 1.

    Devuelve (scan, error_code), donde error_code puede ser None, 'missing', 'invalid_json' o 'incompatible_schema'.
    """
    norm_dir = normalize_host_path(out_dir)
    if not norm_dir:
        return None, "missing"
    summary_path = Path(norm_dir) / "summary.json"
    if not summary_path.is_file():
        return None, "missing"

    try:
        data = json.loads(summary_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None, "invalid_json"

    if not isinstance(data, dict):
        return None, "invalid_json"

    schema_ver = data.get("schema_version")
    if schema_ver != SCHEMA_VERSION:
        return None, "incompatible_schema"

    repo_info = data.get("repo") if isinstance(data.get("repo"), dict) else {}
    tools_raw = data.get("tools") if isinstance(data.get("tools"), list) else []
    totals_raw = data.get("totals") if isinstance(data.get("totals"), dict) else {}
    by_sev_raw = totals_raw.get("by_severity") if isinstance(totals_raw.get("by_severity"), dict) else {}
    findings_raw = data.get("findings") if isinstance(data.get("findings"), list) else []

    tools: list[ToolSummary] = []
    for t in tools_raw:
        if not isinstance(t, dict):
            continue
        raw_total = t.get("total")
        tools.append(
            ToolSummary(
                id=str(t.get("id") or ""),
                label=str(t.get("label") or t.get("id") or ""),
                status=str(t.get("status") or "unknown"),
                report=str(t["report"]) if t.get("report") else None,
                total=int(raw_total) if isinstance(raw_total, int) else None,
            )
        )

    findings: list[Finding] = []
    computed_by_sev = _empty_sev_counts()
    for f in findings_raw:
        if not isinstance(f, dict) or not f.get("id"):
            continue
        sev = severity.normalize(str(f.get("severity") or f.get("native_severity") or "INFO"))
        computed_by_sev[sev] += 1
        raw_scope = str(f.get("scope") or "worktree")
        scope: FindingScope = "history" if raw_scope == "history" else "worktree"
        raw_line = f.get("line")
        line_num = int(raw_line) if isinstance(raw_line, int) and raw_line > 0 else None
        clean_file = str(f.get("file") or "").removeprefix("/src/").removeprefix("./")
        raw_detected = f.get("detected_by")
        detected_by = (
            tuple(str(x) for x in raw_detected if str(x).strip())
            if isinstance(raw_detected, list)
            else ()
        )
        raw_aliases = f.get("aliases")
        aliases = (
            extract_advisory_aliases([str(x) for x in raw_aliases])
            if isinstance(raw_aliases, list)
            else ()
        )
        findings.append(
            Finding(
                id=str(f["id"]),
                tool=str(f.get("tool") or "unknown"),
                scope=scope,
                severity=sev,
                native_severity=str(f.get("native_severity") or sev),
                rule=str(f.get("rule") or ""),
                file=clean_file,
                line=line_num,
                title=str(f.get("title") or ""),
                commit=str(f["commit"]) if f.get("commit") else None,
                package=str(f["package"]) if f.get("package") else None,
                installed=str(f["installed"]) if f.get("installed") else None,
                fixed=str(f["fixed"]) if f.get("fixed") else None,
                detected_by=detected_by,
                aliases=aliases,
            )
        )

    findings, extra_deduped = deduplicate_findings(findings)
    if extra_deduped > 0:
        computed_by_sev = _empty_sev_counts()
        for item in findings:
            computed_by_sev[item.severity] += 1

    by_sev = _empty_sev_counts()
    for lvl in severity.ORDER:
        val = by_sev_raw.get(lvl)
        by_sev[lvl] = int(val) if (isinstance(val, int) and extra_deduped == 0) else computed_by_sev[lvl]

    total_findings = totals_raw.get("findings")
    if not isinstance(total_findings, int) or extra_deduped > 0:
        total_findings = len(findings)

    raw_dedup_val = totals_raw.get("deduplicated")
    deduplicated_count = (int(raw_dedup_val) if isinstance(raw_dedup_val, int) and raw_dedup_val > 0 else 0) + extra_deduped

    return (
        RepoScan(
            schema_version=SCHEMA_VERSION,
            repo_name=str(repo_info.get("name") or ""),
            branch=str(repo_info.get("branch") or "unknown"),
            commit=str(repo_info.get("commit") or ""),
            dirty=bool(repo_info.get("dirty", False)),
            scanned_at=str(data.get("scanned_at") or ""),
            scanned_at_iso=str(data.get("scanned_at_iso") or ""),
            tools=tuple(tools),
            total_findings=total_findings,
            by_severity=by_sev,
            findings=tuple(findings),
            deduplicated_count=deduplicated_count,
        ),
        None,
    )


def serialize_index(index: RunIndex) -> dict[str, Any]:
    """Convierte un RunIndex al diccionario JSON exacto del contrato v1."""
    return {
        "schema_version": index.schema_version,
        "run_id": index.run_id,
        "kind": index.kind,
        "started_at": index.started_at,
        "finished_at": index.finished_at,
        "totals": {
            "repos": index.totals.repos,
            "scanned": index.totals.scanned,
            "with_findings": index.totals.with_findings,
            "failed": index.totals.failed,
            "findings": index.totals.findings,
            "new": index.totals.new,
            "fixed": index.totals.fixed,
        },
        "repos": [
            {
                "repo_id": r.repo_id,
                "name": r.name,
                "path": r.path,
                "status": r.status,
                "exit_code": r.exit_code,
                "duration_s": r.duration_s,
                "out_dir": r.out_dir,
                "log": r.log,
                "branch": r.branch,
                "commit": r.commit,
                "dirty": r.dirty,
                "totals": {
                    "findings": r.total_findings,
                    "by_severity": r.by_severity,
                },
                "first_scan": r.first_scan,
                "prev_run_id": r.prev_run_id,
                "branch_changed": r.branch_changed,
                "new_ids": list(r.new_ids),
                "fixed": [
                    {
                        "id": b.id,
                        "tool": b.tool,
                        "severity": b.severity,
                        "rule": b.rule,
                        "file": b.file,
                    }
                    for b in r.fixed
                ],
                "findings_brief": [
                    {
                        "id": b.id,
                        "tool": b.tool,
                        "severity": b.severity,
                        "rule": b.rule,
                        "file": b.file,
                    }
                    for b in r.findings_brief
                ],
            }
            for r in index.repos
        ],
    }


def _parse_brief_list(raw_list: Any) -> list[FindingBrief]:
    if not isinstance(raw_list, list):
        return []
    result: list[FindingBrief] = []
    for item in raw_list:
        if not isinstance(item, dict) or not item.get("id"):
            continue
        result.append(
            FindingBrief(
                id=str(item["id"]),
                tool=str(item.get("tool") or "unknown"),
                severity=severity.normalize(str(item.get("severity") or "INFO")),
                rule=str(item.get("rule") or ""),
                file=str(item.get("file") or ""),
            )
        )
    return result


def read_index(home: Path, run_id: str) -> RunIndex | None:
    """Lee ~/.secdash/runs/<run_id>/index.json si existe y es compatible."""
    idx_path = home / "runs" / run_id / "index.json"
    if not idx_path.is_file():
        return None
    try:
        data = json.loads(idx_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        return None

    totals_raw = data.get("totals") if isinstance(data.get("totals"), dict) else {}
    totals = RunTotals(
        repos=int(totals_raw.get("repos") or 0),
        scanned=int(totals_raw.get("scanned") or 0),
        with_findings=int(totals_raw.get("with_findings") or 0),
        failed=int(totals_raw.get("failed") or 0),
        findings=int(totals_raw.get("findings") or 0),
        new=int(totals_raw.get("new") or 0),
        fixed=int(totals_raw.get("fixed") or 0),
    )

    valid_statuses: set[str] = {"ok", "partial", "failed", "timeout", "skipped", "incompatible_schema"}
    repos: list[RepoIndexEntry] = []
    for r in data.get("repos") or []:
        if not isinstance(r, dict) or not r.get("repo_id"):
            continue
        r_totals = r.get("totals") if isinstance(r.get("totals"), dict) else {}
        r_by_sev_raw = r_totals.get("by_severity") if isinstance(r_totals.get("by_severity"), dict) else {}
        by_sev = _empty_sev_counts()
        for lvl in severity.ORDER:
            if isinstance(r_by_sev_raw.get(lvl), int):
                by_sev[lvl] = int(r_by_sev_raw[lvl])

        raw_status = str(r.get("status") or "failed")
        status_val: RepoRunStatus = raw_status if raw_status in valid_statuses else "failed"  # type: ignore[assignment]

        repos.append(
            RepoIndexEntry(
                repo_id=str(r["repo_id"]),
                name=str(r.get("name") or r["repo_id"]),
                path=normalize_host_path(str(r.get("path") or "")),
                status=status_val,
                exit_code=int(r.get("exit_code") or 0),
                duration_s=int(r.get("duration_s") or 0),
                out_dir=normalize_host_path(str(r.get("out_dir") or "")) if r.get("out_dir") else "",
                log=str(r.get("log") or ""),
                branch=str(r["branch"]) if r.get("branch") else None,
                commit=str(r["commit"]) if r.get("commit") else None,
                dirty=bool(r.get("dirty", False)),
                total_findings=int(r_totals.get("findings") or 0),
                by_severity=by_sev,
                first_scan=bool(r.get("first_scan", False)),
                prev_run_id=str(r["prev_run_id"]) if r.get("prev_run_id") else None,
                branch_changed=bool(r.get("branch_changed", False)),
                new_ids=[str(x) for x in (r.get("new_ids") or [])],
                fixed=_parse_brief_list(r.get("fixed")),
                findings_brief=_parse_brief_list(r.get("findings_brief")),
            )
        )

    raw_kind = str(data.get("kind") or "full")
    kind: RunKind = "partial" if raw_kind == "partial" else "full"

    return RunIndex(
        schema_version=SCHEMA_VERSION,
        run_id=str(data.get("run_id") or run_id),
        kind=kind,
        started_at=str(data.get("started_at") or ""),
        finished_at=str(data.get("finished_at") or ""),
        totals=totals,
        repos=repos,
    )


def load_triage(home: Path) -> dict[str, TriageEntry]:
    """Carga el mapa '<repo_id>:<finding_id>' -> TriageEntry desde ~/.secdash/triage.json."""
    triage_path = home / "triage.json"
    if not triage_path.is_file():
        return {}
    try:
        data = json.loads(triage_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {}
    if not isinstance(data, dict) or data.get("schema_version") != SCHEMA_VERSION:
        return {}
    items_raw = data.get("items")
    if not isinstance(items_raw, dict):
        return {}

    result: dict[str, TriageEntry] = {}
    for key, val in items_raw.items():
        if not isinstance(val, dict):
            continue
        raw_state = str(val.get("state") or "")
        if raw_state not in ("false_positive", "accepted"):
            continue
        state_typed: TriageState = "false_positive" if raw_state == "false_positive" else "accepted"
        result[str(key)] = TriageEntry(
            state=state_typed,
            note=str(val.get("note") or ""),
            date=str(val.get("date") or ""),
            rule=str(val.get("rule") or ""),
            file=str(val.get("file") or ""),
        )
    return result


def save_triage(home: Path, items: dict[str, TriageEntry]) -> None:
    """Guarda ~/.secdash/triage.json de forma atómica."""
    payload = {
        "schema_version": SCHEMA_VERSION,
        "items": {
            key: {
                "state": entry.state,
                "note": entry.note,
                "date": entry.date,
                "rule": entry.rule,
                "file": entry.file,
            }
            for key, entry in sorted(items.items())
        },
    }
    write_json_atomic(home / "triage.json", payload)


def _is_windows_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
    process_query_limited_information = 0x1000
    still_active = 259
    handle = kernel32.OpenProcess(process_query_limited_information, False, pid)
    if not handle:
        return False
    try:
        exit_code = ctypes.c_ulong()
        if kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)):
            return int(exit_code.value) == still_active
        return False
    finally:
        kernel32.CloseHandle(handle)


def _is_posix_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def is_scan_locked(home: Path) -> bool:
    """Comprueba ~/.secdash/run.lock verificando PID/WINPID para saber si hay un escaneo activo."""
    lock_dir = home / "run.lock"
    if not lock_dir.is_dir():
        return False

    if os.name == "nt":
        winpid_file = lock_dir / "winpid"
        if winpid_file.is_file():
            try:
                winpid = int(winpid_file.read_text(encoding="utf-8", errors="replace").strip())
                return _is_windows_pid_alive(winpid)
            except (OSError, ValueError):
                pass
        # Si solo existe PID de MSYS2 sin winpid, validar por antigüedad (< 4 horas)
        started_file = lock_dir / "started_at"
        if started_file.is_file():
            try:
                age_s = datetime.now(timezone.utc).timestamp() - started_file.stat().st_mtime
                return age_s < 4 * 3600
            except OSError:
                return False
        return False

    pid_file = lock_dir / "pid"
    if pid_file.is_file():
        try:
            pid = int(pid_file.read_text(encoding="utf-8", errors="replace").strip())
            return _is_posix_pid_alive(pid)
        except (OSError, ValueError):
            return False
    return False
