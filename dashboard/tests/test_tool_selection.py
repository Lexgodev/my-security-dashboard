"""Pruebas unitarias para la selección de herramientas en `actions.py` y scripts Bash."""

from __future__ import annotations

import io
import subprocess
from pathlib import Path
from typing import Any

import pytest

from secdash.actions import run_repo_rescan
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
