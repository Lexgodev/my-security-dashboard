"""Pruebas unitarias y TUI headless para descubrimiento de repositorios y `DirectoryExplorerScreen`."""

from __future__ import annotations

import asyncio
import copy
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from textual.widgets import Button, DataTable, Input

from secdash.collect import collect_run
from secdash.config import SecDashConfig
from secdash.discover import discover_repositories
from secdash.tui.app import SecDashApp

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "summary_sample.json"


def _init_fake_git_repo(repo_dir: Path, branch: str = "main") -> None:
    git_dir = repo_dir / ".git"
    git_dir.mkdir(parents=True, exist_ok=True)
    (git_dir / "HEAD").write_text(f"ref: refs/heads/{branch}\n", encoding="utf-8")


def test_discover_repositories_classifies_states_and_skips_submodules(tmp_path: Path) -> None:
    home = tmp_path / "secdash_home"
    home.mkdir()
    (home / "scanignore").write_text("# Repositorios excluidos\narchived-*\n", encoding="utf-8")

    workspace = tmp_path / "workspace"
    sample: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))

    # 1. Repo indexado en ~/.secdash
    repo_indexed = workspace / "alpha-indexed"
    _init_fake_git_repo(repo_indexed, branch="main")
    out_indexed = repo_indexed / "analysis" / "main_20261203-080000"
    out_indexed.mkdir(parents=True)
    (out_indexed / "summary.json").write_text(json.dumps(sample), encoding="utf-8")

    run_id = "20261203-080000"
    run_dir = home / "runs" / run_id
    run_dir.mkdir(parents=True)
    (run_dir / "run.tsv").write_text(
        "repo_id\tname\trel_path\thost_path\tstatus\texit_code\tduration_s\tout_dir\tlog\n"
        f"alpha-indexed\talpha-indexed\talpha-indexed\t{repo_indexed.as_posix()}\tok\t0\t20\t{out_indexed.as_posix()}\t\n",
        encoding="utf-8",
    )
    collect_run(home, run_id, kind="full")
    (home / "latest").write_text(f"{run_id}\n", encoding="utf-8")
    (home / "latest-full").write_text(f"{run_id}\n", encoding="utf-8")

    # 2. Repo con analysis/ local previo pero no indexado en ~/.secdash
    repo_local = workspace / "beta-local"
    _init_fake_git_repo(repo_local, branch="develop")
    clean_sample = copy.deepcopy(sample)
    clean_sample["repo"]["name"] = "beta-local"
    clean_sample["findings"] = []
    clean_sample["totals"] = {
        "findings": 0,
        "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
    }
    out_local = repo_local / "analysis" / "develop_20261201-123000"
    out_local.mkdir(parents=True)
    (out_local / "summary.json").write_text(json.dumps(clean_sample), encoding="utf-8")

    # 3. Repo pendiente (nunca analizado)
    repo_pending = workspace / "team" / "gamma-unscanned"
    _init_fake_git_repo(repo_pending, branch="feat/auth")

    # 4. Repo ignorado por scanignore
    repo_ignored = workspace / "archived-legacy"
    _init_fake_git_repo(repo_ignored, branch="master")

    # 5. Submódulo Git y dependencia dentro de node_modules (deben omitirse)
    submod = repo_indexed / "vendor_submod"
    submod.mkdir(parents=True)
    (submod / ".git").write_text("gitdir: ../.git/modules/vendor_submod\n", encoding="utf-8")
    _init_fake_git_repo(workspace / "node_modules" / "nested-pkg")

    discovered = discover_repositories(workspace, secdash_home=home, max_depth=3)
    by_name = {item.name: item for item in discovered}

    assert set(by_name.keys()) == {"alpha-indexed", "beta-local", "gamma-unscanned", "archived-legacy"}

    assert by_name["alpha-indexed"].analysis_state == "analyzed"
    assert by_name["alpha-indexed"].is_analyzed is True
    assert by_name["alpha-indexed"].findings_count == 3
    assert by_name["alpha-indexed"].worst_severity == "CRITICAL"

    assert by_name["beta-local"].analysis_state == "analyzed_local"
    assert by_name["beta-local"].is_analyzed is True
    assert by_name["beta-local"].findings_count == 0

    assert by_name["gamma-unscanned"].analysis_state == "unscanned"
    assert by_name["gamma-unscanned"].is_analyzed is False
    assert by_name["gamma-unscanned"].rel_path == "team/gamma-unscanned"
    assert by_name["gamma-unscanned"].branch == "feat/auth"

    assert by_name["archived-legacy"].analysis_state == "ignored"
    assert by_name["archived-legacy"].ignored is True


async def test_tui_directory_explorer_lists_repos_and_launches_scan(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    home = tmp_path / "secdash_home"
    home.mkdir()
    workspace_a = tmp_path / "workspace_a"
    workspace_b = tmp_path / "workspace_b"

    repo_a1 = workspace_a / "api-scanned"
    repo_a2 = workspace_a / "worker-pending"
    _init_fake_git_repo(repo_a1, branch="main")
    _init_fake_git_repo(repo_a2, branch="main")

    repo_b1 = workspace_b / "mobile-pending"
    _init_fake_git_repo(repo_b1, branch="release")

    sample: dict[str, Any] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    out_a1 = repo_a1 / "analysis" / "main_20261203-090000"
    out_a1.mkdir(parents=True)
    (out_a1 / "summary.json").write_text(json.dumps(sample), encoding="utf-8")

    run_init = "20261203-090000"
    run_init_dir = home / "runs" / run_init
    run_init_dir.mkdir(parents=True)
    (run_init_dir / "run.tsv").write_text(
        "repo_id\tname\trel_path\thost_path\tstatus\texit_code\tduration_s\tout_dir\tlog\n"
        f"api-scanned\tapi-scanned\tapi-scanned\t{repo_a1.as_posix()}\tok\t0\t15\t{out_a1.as_posix()}\t\n",
        encoding="utf-8",
    )
    collect_run(home, run_init, kind="full")
    (home / "latest").write_text(f"{run_init}\n", encoding="utf-8")
    (home / "latest-full").write_text(f"{run_init}\n", encoding="utf-8")
    (home / "config").write_text(f'SCAN_ROOTS=("{workspace_a.as_posix()}")\n', encoding="utf-8")

    scanned_calls: list[Path] = []

    def _fake_run_repo_rescan(
        repo_path: Path,
        config: SecDashConfig,
        on_line: Callable[[str], None] | None = None,
        tools: object = None,
    ) -> int:
        scanned_calls.append(repo_path)
        if on_line:
            on_line(f"[1/4] Mock scan for {repo_path.name}")
            on_line("Resumen: 1 repo escaneado (0 hallazgos)")

        clean_payload = copy.deepcopy(sample)
        clean_payload["repo"]["name"] = repo_path.name
        clean_payload["findings"] = []
        clean_payload["totals"] = {
            "findings": 0,
            "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        }
        run_id = f"20261203-11000{len(scanned_calls)}"
        out_dir = repo_path / "analysis" / f"main_{run_id}"
        out_dir.mkdir(parents=True, exist_ok=True)
        (out_dir / "summary.json").write_text(json.dumps(clean_payload), encoding="utf-8")

        r_dir = config.home / "runs" / run_id
        r_dir.mkdir(parents=True, exist_ok=True)
        (r_dir / "run.tsv").write_text(
            "repo_id\tname\trel_path\thost_path\tstatus\texit_code\tduration_s\tout_dir\tlog\n"
            f"{repo_path.name}\t{repo_path.name}\t{repo_path.name}\t{repo_path.as_posix()}\tok\t0\t5\t{out_dir.as_posix()}\t\n",
            encoding="utf-8",
        )
        collect_run(config.home, run_id, kind="partial")
        (config.home / "latest").write_text(f"{run_id}\n", encoding="utf-8")
        return 0

    monkeypatch.setattr("secdash.tui.screens.run_repo_rescan", _fake_run_repo_rescan)

    app = SecDashApp(secdash_home=home)
    async with app.run_test(size=(150, 44)) as pilot:
        await pilot.pause()
        main_repos_tbl = app.query_one("#repos", DataTable)
        assert main_repos_tbl.row_count == 1

        # Abrir explorador de directorios con 'd'
        await pilot.press("d")
        await pilot.pause()

        dir_tbl = app.screen.query_one("#dir-repos-table", DataTable)
        assert dir_tbl.row_count == 2

        # Escanear pendientes ('p') en workspace_a -> confirmar ScanOptionsModal -> escanea worker-pending
        await pilot.press("p")
        await pilot.pause()
        await pilot.press("enter")
        for _ in range(20):
            await asyncio.sleep(0.05)
            await pilot.pause()
            close_btns = app.screen.query("#btn-close-scan")
            if close_btns and not close_btns.first(Button).disabled:
                break

        await pilot.press("enter")
        await pilot.pause()

        assert len(scanned_calls) == 1
        assert scanned_calls[0].name == "worker-pending"

        # Cambiar de directorio escribiendo en #dir-path-input hacia workspace_b
        dir_input = app.screen.query_one("#dir-path-input", Input)
        dir_input.value = workspace_b.as_posix()
        await dir_input.action_submit()
        await pilot.pause()

        assert dir_tbl.row_count == 1
        # Marcar con Espacio y escanear con 'r' -> confirmar ScanOptionsModal
        await pilot.press("space")
        await pilot.pause()
        await pilot.press("r")
        await pilot.pause()
        await pilot.press("enter")
        for _ in range(20):
            await asyncio.sleep(0.05)
            await pilot.pause()
            close_btns = app.screen.query("#btn-close-scan")
            if close_btns and not close_btns.first(Button).disabled:
                break

        await pilot.press("enter")
        await pilot.pause()
        assert len(scanned_calls) == 2
        assert scanned_calls[1].name == "mobile-pending"

        # Subir al directorio padre ('u') -> descubre los 3 repos preservando el cursor sobre mobile-pending
        await pilot.press("u")
        await pilot.pause()
        assert dir_tbl.row_count == 3

        # Pulsar Enter sobre mobile-pending (ya analizado) -> cierra explorador y salta a él en el dashboard
        await pilot.press("enter")
        await pilot.pause()
        assert main_repos_tbl.row_count == 3
        assert app.selected_repo_id == "mobile-pending"
