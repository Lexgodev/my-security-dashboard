"""Pruebas unitarias de `secdash.collect`, `secdash.store`, `secdash.state` y `secdash.config`."""

from __future__ import annotations

import copy
import json
import shutil
from pathlib import Path
from typing import Any

from secdash.collect import collect_run
from secdash.config import load_config
from secdash.state import load_current_state

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "summary_sample.json"


def _load_sample_summary() -> dict[str, Any]:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def _write_run_tsv(run_dir: Path, rows: list[tuple[str, ...]]) -> None:
    run_dir.mkdir(parents=True, exist_ok=True)
    header = "repo_id\tname\trel_path\thost_path\tstatus\texit_code\tduration_s\tout_dir\tlog"
    lines = [header] + ["\t".join(r) for r in rows]
    (run_dir / "run.tsv").write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_first_scan_marks_zero_new_and_builds_index(tmp_path: Path) -> None:
    home = tmp_path / "secdash_home"
    out_dir = tmp_path / "repos" / "sample-backend-api" / "analysis" / "main_20261202-090000"
    out_dir.mkdir(parents=True)
    (out_dir / "summary.json").write_text(
        json.dumps(_load_sample_summary(), indent=2),
        encoding="utf-8",
    )

    run_id = "20261202-090000"
    _write_run_tsv(
        home / "runs" / run_id,
        [
            (
                "work__sample-backend-api",
                "sample-backend-api",
                "work/sample-backend-api",
                (tmp_path / "repos" / "sample-backend-api").as_posix(),
                "ok",
                "0",
                "42",
                out_dir.as_posix(),
                "repos/work__sample-backend-api.log",
            )
        ],
    )

    index, summary_line = collect_run(home, run_id, kind="full")
    assert index.totals.repos == 1
    assert index.totals.scanned == 1
    assert index.totals.with_findings == 1
    assert index.totals.findings == 3
    assert index.totals.new == 0
    assert index.totals.fixed == 0
    assert "0 nuevos" in summary_line

    repo_entry = index.repos[0]
    assert repo_entry.first_scan is True
    assert repo_entry.new_ids == []
    assert repo_entry.fixed == []
    assert len(repo_entry.findings_brief) == 3


def test_daily_diff_detects_new_fixed_and_branch_change_after_cleanup(tmp_path: Path) -> None:
    home = tmp_path / "secdash_home"
    repo_root = tmp_path / "repos" / "sample-backend-api"

    # Corrida día 1 (3 hallazgos en rama 'main')
    out_day1 = repo_root / "analysis" / "main_20261202-090000"
    out_day1.mkdir(parents=True)
    sample_day1 = _load_sample_summary()
    (out_day1 / "summary.json").write_text(json.dumps(sample_day1), encoding="utf-8")

    run1 = "20261202-090000"
    _write_run_tsv(
        home / "runs" / run1,
        [
            (
                "work__sample-backend-api",
                "sample-backend-api",
                "work/sample-backend-api",
                repo_root.as_posix(),
                "ok",
                "0",
                "35",
                out_day1.as_posix(),
                "repos/work__sample-backend-api.log",
            )
        ],
    )
    collect_run(home, run1, kind="full")

    # Simular que la limpieza automática borró la carpeta analysis/ del día 1
    shutil.rmtree(out_day1)

    # Corrida día 2: se corrige 1 hallazgo (7b2e4d8a1c9f0e32), se añade 1 nuevo y cambia la rama
    sample_day2 = copy.deepcopy(sample_day1)
    sample_day2["repo"]["branch"] = "feat/security-fixes"
    sample_day2["findings"] = [
        f for f in sample_day2["findings"] if f["id"] != "7b2e4d8a1c9f0e32"
    ] + [
        {
            "id": "deadbeef12345678",
            "tool": "semgrep",
            "scope": "worktree",
            "severity": "HIGH",
            "native_severity": "ERROR",
            "rule": "javascript.express.sql-injection",
            "file": "src/db/query.js",
            "line": 88,
            "title": "Potential SQL injection",
            "commit": None,
            "package": None,
            "installed": None,
            "fixed": None,
        }
    ]
    sample_day2["totals"]["findings"] = 3
    sample_day2["totals"]["by_severity"] = {
        "CRITICAL": 1,
        "HIGH": 2,
        "MEDIUM": 0,
        "LOW": 0,
        "INFO": 0,
    }

    out_day2 = repo_root / "analysis" / "feat__security-fixes_20261203-090000"
    out_day2.mkdir(parents=True)
    (out_day2 / "summary.json").write_text(json.dumps(sample_day2), encoding="utf-8")

    run2 = "20261203-090000"
    _write_run_tsv(
        home / "runs" / run2,
        [
            (
                "work__sample-backend-api",
                "sample-backend-api",
                "work/sample-backend-api",
                repo_root.as_posix(),
                "ok",
                "0",
                "40",
                out_day2.as_posix(),
                "repos/work__sample-backend-api.log",
            )
        ],
    )

    index2, _ = collect_run(home, run2, kind="full")
    entry2 = index2.repos[0]
    assert entry2.first_scan is False
    assert entry2.prev_run_id == run1
    assert entry2.branch_changed is True
    assert entry2.new_ids == ["deadbeef12345678"]
    assert [f.id for f in entry2.fixed] == ["7b2e4d8a1c9f0e32"]
    assert index2.totals.new == 1
    assert index2.totals.fixed == 1


def test_incompatible_schema_skipped_timeout_and_partial_merge(tmp_path: Path) -> None:
    home = tmp_path / "secdash_home"

    # Repo 1: OK con 3 hallazgos
    out_ok = tmp_path / "r1" / "out"
    out_ok.mkdir(parents=True)
    (out_ok / "summary.json").write_text(json.dumps(_load_sample_summary()), encoding="utf-8")

    # Repo 2: Esquema incompatible (schema_version = 99)
    out_bad_schema = tmp_path / "r2" / "out"
    out_bad_schema.mkdir(parents=True)
    bad_payload = _load_sample_summary()
    bad_payload["schema_version"] = 99
    (out_bad_schema / "summary.json").write_text(json.dumps(bad_payload), encoding="utf-8")

    run_full = "20261203-090000"
    _write_run_tsv(
        home / "runs" / run_full,
        [
            ("r1", "alpha-api", "alpha-api", (tmp_path / "r1").as_posix(), "ok", "0", "20", out_ok.as_posix(), ""),
            (
                "r2",
                "beta-legacy",
                "beta-legacy",
                (tmp_path / "r2").as_posix(),
                "ok",
                "0",
                "12",
                out_bad_schema.as_posix(),
                "",
            ),
            ("r3", "gamma-hang", "gamma-hang", (tmp_path / "r3").as_posix(), "timeout", "124", "1800", "", ""),
            ("r4", "delta-fork", "delta-fork", (tmp_path / "r4").as_posix(), "skipped", "0", "0", "", ""),
        ],
    )
    collect_run(home, run_full, kind="full")
    (home / "latest").write_text(f"{run_full}\n", encoding="utf-8")
    (home / "latest-full").write_text(f"{run_full}\n", encoding="utf-8")

    snap = load_current_state(home)
    assert snap.totals.repos == 4
    assert snap.totals.failed == 2  # beta-legacy (incompatible_schema) + gamma-hang (timeout)
    statuses_by_id = {rs.entry.repo_id: rs.entry.status for rs in snap.repos}
    assert statuses_by_id["r2"] == "incompatible_schema"
    assert statuses_by_id["r3"] == "timeout"
    assert statuses_by_id["r4"] == "skipped"
    # Los repositorios con error deben aparecer al principio y los skipped al final
    assert snap.repos[-1].entry.repo_id == "r4"

    # Re-escaneo partial posterior de r1 que deja 0 hallazgos
    out_r1_clean = tmp_path / "r1" / "out2"
    out_r1_clean.mkdir(parents=True)
    clean_payload = _load_sample_summary()
    clean_payload["findings"] = []
    clean_payload["totals"] = {
        "findings": 0,
        "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
    }
    (out_r1_clean / "summary.json").write_text(json.dumps(clean_payload), encoding="utf-8")

    run_partial = "20261203-101500"
    _write_run_tsv(
        home / "runs" / run_partial,
        [("r1", "alpha-api", "alpha-api", (tmp_path / "r1").as_posix(), "ok", "0", "15", out_r1_clean.as_posix(), "")],
    )
    collect_run(home, run_partial, kind="partial")
    (home / "latest").write_text(f"{run_partial}\n", encoding="utf-8")

    snap_after = load_current_state(home)
    r1_state = next(rs for rs in snap_after.repos if rs.entry.repo_id == "r1")
    assert len(r1_state.visible_findings) == 0
    assert len(r1_state.entry.fixed) == 3


def test_config_parses_multiline_arrays_and_crlf(tmp_path: Path) -> None:
    home = tmp_path / "cfg_home"
    home.mkdir()
    raw_cfg = (
        "# Comentario inicial\r\n"
        "SCAN_ROOTS=(\r\n"
        '  "C:/Users/demo/repos"\r\n'
        '  "D:/work"\r\n'
        ")\r\n"
        'EDITOR_CMD=\'cursor -g "{path}:{line}"\' # comentario al final\r\n'
        'TUI_THEME="tokyo-night-sec"\r\n'
        "KEEP_RUNS=45\r\n"
        "MAX_DEPTH=4\r\n"
    )
    (home / "config").write_bytes(raw_cfg.encode("utf-8"))

    cfg = load_config(home)
    assert cfg.editor_cmd == 'cursor -g "{path}:{line}"'
    assert cfg.tui_theme == "tokyo-night-sec"
    assert cfg.keep_runs == 45
    assert cfg.max_depth == 4
    assert [p.as_posix() for p in cfg.scan_roots] == ["C:/Users/demo/repos", "D:/work"]


def test_multiple_partial_runs_accumulate_without_full_run(tmp_path: Path) -> None:
    home = tmp_path / "secdash_home"
    sample = _load_sample_summary()

    out_a = tmp_path / "repos" / "service-a" / "analysis" / "main_20261203-100000"
    out_a.mkdir(parents=True)
    (out_a / "summary.json").write_text(json.dumps(sample), encoding="utf-8")

    run_p1 = "20261203-100000"
    _write_run_tsv(
        home / "runs" / run_p1,
        [("service-a", "service-a", "service-a", (tmp_path / "repos" / "service-a").as_posix(), "ok", "0", "12", out_a.as_posix(), "")],
    )
    collect_run(home, run_p1, kind="partial")
    (home / "latest").write_text(f"{run_p1}\n", encoding="utf-8")

    clean_sample = copy.deepcopy(sample)
    clean_sample["repo"]["name"] = "service-b"
    clean_sample["findings"] = []
    clean_sample["totals"] = {
        "findings": 0,
        "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
    }
    out_b = tmp_path / "repos" / "service-b" / "analysis" / "main_20261203-100500"
    out_b.mkdir(parents=True)
    (out_b / "summary.json").write_text(json.dumps(clean_sample), encoding="utf-8")

    run_p2 = "20261203-100500"
    _write_run_tsv(
        home / "runs" / run_p2,
        [("service-b", "service-b", "service-b", (tmp_path / "repos" / "service-b").as_posix(), "ok", "0", "9", out_b.as_posix(), "")],
    )
    collect_run(home, run_p2, kind="partial")
    (home / "latest").write_text(f"{run_p2}\n", encoding="utf-8")

    snap = load_current_state(home)
    assert snap.base_run is not None
    assert snap.base_run.run_id == run_p2
    assert snap.totals.repos == 2
    assert {rs.entry.name for rs in snap.repos} == {"service-a", "service-b"}
