"""Pruebas unitarias para la selección de herramientas en `actions.py` y scripts Bash."""

from __future__ import annotations

import io
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from secdash.actions import run_repo_rescan
from secdash.collect import collect_run
from secdash.config import ALL_SCANNER_TOOL_IDS, SecDashConfig


class _FakeProc:
    def __init__(self, rc: int = 0) -> None:
        self.stdout = io.BytesIO(b"Escaneo simulado\n")
        self._rc = rc

    def wait(self) -> int:
        return self._rc


def test_run_repo_rescan_passes_tools_flag_only_for_subset(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_script = tmp_path / "run-all.sh"
    fake_script.write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()

    captured_cmds: list[list[str]] = []

    def fake_popen(cmd: list[str], **_kwargs: Any) -> _FakeProc:
        captured_cmds.append(cmd)
        return _FakeProc(0)

    monkeypatch.setattr("secdash.actions.resolve_git_bash", lambda _cfg: "/bin/bash")
    monkeypatch.setattr(subprocess, "Popen", fake_popen)

    cfg = SecDashConfig(home=tmp_path / "home")

    # 1) Escaneo completo (tools=None) -> no debe pasar --tools
    rc_all = run_repo_rescan(repo_dir, cfg, run_all_script=fake_script)
    assert rc_all == 0
    assert "--tools" not in captured_cmds[-1]

    # 2) Todas las herramientas explícitas -> tampoco necesita --tools
    rc_explicit_all = run_repo_rescan(
        repo_dir,
        cfg,
        run_all_script=fake_script,
        tools=list(ALL_SCANNER_TOOL_IDS),
    )
    assert rc_explicit_all == 0
    assert "--tools" not in captured_cmds[-1]

    # 3) Subconjunto específico (ej. solo gitleaks y trivy)
    rc_subset = run_repo_rescan(
        repo_dir,
        cfg,
        run_all_script=fake_script,
        tools=["gitleaks", "trivy", "gitleaks"],
    )
    assert rc_subset == 0
    cmd = captured_cmds[-1]
    idx = cmd.index("--tools")
    assert cmd[idx + 1] == "gitleaks,trivy"


def test_security_scan_script_rejects_unknown_tool() -> None:
    repo_root = Path(__file__).resolve().parents[2]
    script = repo_root / "bin" / "security-scan.sh"
    proc = subprocess.run(
        ["bash", str(script), "--tools", "gitleaks,no-existe"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode != 0
    assert "Unknown tool 'no-existe'" in proc.stderr


def _write_run(home: Path, run_id: str, repo_dir: Path, out_dir: Path, summary: dict[str, Any]) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "summary.json").write_text(json.dumps(summary), encoding="utf-8")
    run_dir = home / "runs" / run_id
    run_dir.mkdir(parents=True, exist_ok=True)
    (run_dir / "run.tsv").write_text(
        "repo_id\tname\trel_path\thost_path\tstatus\texit_code\tduration_s\tout_dir\tlog\n"
        f"r1\tdemo\tdemo\t{repo_dir.as_posix()}\tok\t0\t5\t{out_dir.as_posix()}\t\n",
        encoding="utf-8",
    )


def _base_summary(tools: list[dict[str, Any]], findings: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "generator": {"name": "security-scan.sh", "version": "1.1.0"},
        "repo": {"name": "demo", "branch": "main", "commit": "abc1234", "dirty": False},
        "scanned_at": "2026-12-19 10:00:00",
        "scanned_at_iso": "2026-12-19T10:00:00-0300",
        "tools": tools,
        "totals": {
            "findings": len(findings),
            "by_severity": {
                "CRITICAL": sum(1 for f in findings if f["severity"] == "CRITICAL"),
                "HIGH": sum(1 for f in findings if f["severity"] == "HIGH"),
                "MEDIUM": sum(1 for f in findings if f["severity"] == "MEDIUM"),
                "LOW": sum(1 for f in findings if f["severity"] == "LOW"),
                "INFO": sum(1 for f in findings if f["severity"] == "INFO"),
            },
        },
        "findings": findings,
    }


def test_collect_partial_tools_does_not_mark_omitted_tools_fixed(tmp_path: Path) -> None:
    home = tmp_path / "home"
    repo_dir = tmp_path / "demo"
    repo_dir.mkdir()

    f_trivy = {
        "id": "trivy-1",
        "tool": "trivy",
        "scope": "worktree",
        "severity": "HIGH",
        "native_severity": "HIGH",
        "rule": "CVE-2026-1000",
        "file": "package-lock.json",
        "line": None,
        "title": "Vuln trivy",
    }
    f_gitleaks = {
        "id": "gitleaks-1",
        "tool": "gitleaks",
        "scope": "worktree",
        "severity": "HIGH",
        "native_severity": "SECRET",
        "rule": "generic-api-key",
        "file": ".env",
        "line": 1,
        "title": "Secret",
    }
    f_semgrep = {
        "id": "semgrep-1",
        "tool": "semgrep",
        "scope": "worktree",
        "severity": "MEDIUM",
        "native_severity": "WARNING",
        "rule": "python.lang.security",
        "file": "app.py",
        "line": 10,
        "title": "Issue semgrep",
    }

    # Corrida 1: escaneo completo con hallazgos en las 3 herramientas
    _write_run(
        home,
        "20261219-100000",
        repo_dir,
        repo_dir / "analysis" / "run1",
        _base_summary(
            [
                {"id": "trivy", "label": "Trivy", "status": "ok", "report": None, "total": 1},
                {"id": "gitleaks", "label": "Gitleaks", "status": "ok", "report": None, "total": 1},
                {"id": "semgrep", "label": "Semgrep", "status": "ok", "report": None, "total": 1},
            ],
            [f_trivy, f_gitleaks, f_semgrep],
        ),
    )
    collect_run(home, "20261219-100000", kind="full")

    # Corrida 2: solo gitleaks; el secreto fue corregido, trivy y semgrep fueron omitidos
    _write_run(
        home,
        "20261219-110000",
        repo_dir,
        repo_dir / "analysis" / "run2",
        _base_summary(
            [
                {"id": "trivy", "label": "Trivy", "status": "skipped (not selected)", "report": None, "total": None},
                {"id": "gitleaks", "label": "Gitleaks", "status": "ok", "report": None, "total": 0},
                {"id": "semgrep", "label": "Semgrep", "status": "skipped (not selected)", "report": None, "total": None},
            ],
            [],
        ),
    )
    idx2, _ = collect_run(home, "20261219-110000", kind="partial")
    entry2 = idx2.repos[0]
    assert [b.id for b in entry2.fixed] == ["gitleaks-1"]
    assert {b.id for b in entry2.findings_brief} == {"trivy-1", "semgrep-1"}

    # Corrida 3: escaneo completo de nuevo; trivy y semgrep NO deben marcarse como nuevos
    _write_run(
        home,
        "20261219-120000",
        repo_dir,
        repo_dir / "analysis" / "run3",
        _base_summary(
            [
                {"id": "trivy", "label": "Trivy", "status": "ok", "report": None, "total": 1},
                {"id": "gitleaks", "label": "Gitleaks", "status": "ok", "report": None, "total": 0},
                {"id": "semgrep", "label": "Semgrep", "status": "ok", "report": None, "total": 1},
            ],
            [f_trivy, f_semgrep],
        ),
    )
    idx3, _ = collect_run(home, "20261219-120000", kind="full")
    entry3 = idx3.repos[0]
    assert entry3.new_ids == []
    assert entry3.fixed == []
