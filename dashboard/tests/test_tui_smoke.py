"""Pruebas headless de extremo a extremo para `SecDashApp` usando `App.run_test()` de Textual."""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

from textual.widgets import DataTable, RadioButton, SelectionList

from secdash.collect import collect_run
from secdash.store import load_triage
from secdash.tui.app import THEME_CYCLE, SecDashApp
from secdash.tui.screens import ScanOptionsModal

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "summary_sample.json"


def _build_two_run_environment(tmp_path: Path) -> Path:
    home = tmp_path / "secdash_home"
    sample = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))

    # Corrida 1: 2 hallazgos en sample-backend-api + 0 en clean-service
    sample_run1: dict[str, Any] = copy.deepcopy(sample)
    sample_run1["findings"] = sample["findings"][:2]
    sample_run1["totals"]["findings"] = 2

    out_be_1 = tmp_path / "repos" / "sample-backend-api" / "analysis" / "main_20261202-090000"
    out_be_1.mkdir(parents=True)
    (out_be_1 / "summary.json").write_text(json.dumps(sample_run1), encoding="utf-8")

    clean_summary: dict[str, Any] = copy.deepcopy(sample)
    clean_summary["repo"]["name"] = "clean-service"
    clean_summary["findings"] = []
    clean_summary["totals"] = {
        "findings": 0,
        "by_severity": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0},
    }
    out_clean_1 = tmp_path / "repos" / "clean-service" / "analysis" / "main_20261202-090000"
    out_clean_1.mkdir(parents=True)
    (out_clean_1 / "summary.json").write_text(json.dumps(clean_summary), encoding="utf-8")

    run1_dir = home / "runs" / "20261202-090000"
    run1_dir.mkdir(parents=True)
    (run1_dir / "run.tsv").write_text(
        "repo_id\tname\trel_path\thost_path\tstatus\texit_code\tduration_s\tout_dir\tlog\n"
        f"be\tsample-backend-api\tsample-backend-api\t{(tmp_path / 'repos' / 'sample-backend-api').as_posix()}\tok\t0\t30\t{out_be_1.as_posix()}\t\n"
        f"clean\tclean-service\tclean-service\t{(tmp_path / 'repos' / 'clean-service').as_posix()}\tok\t0\t10\t{out_clean_1.as_posix()}\t\n",
        encoding="utf-8",
    )
    collect_run(home, "20261202-090000", kind="full")

    # Corrida 2: aparece el 3er hallazgo (7b2e4d8a1c9f0e32 -> NUEVO) y existe summary.md
    out_be_2 = tmp_path / "repos" / "sample-backend-api" / "analysis" / "main_20261203-090000"
    out_be_2.mkdir(parents=True)
    (out_be_2 / "summary.json").write_text(json.dumps(sample), encoding="utf-8")
    (out_be_2 / "summary.md").write_text("# Security scan: sample-backend-api\n", encoding="utf-8")

    run2_dir = home / "runs" / "20261203-090000"
    run2_dir.mkdir(parents=True)
    (run2_dir / "run.tsv").write_text(
        "repo_id\tname\trel_path\thost_path\tstatus\texit_code\tduration_s\tout_dir\tlog\n"
        f"be\tsample-backend-api\tsample-backend-api\t{(tmp_path / 'repos' / 'sample-backend-api').as_posix()}\tok\t0\t32\t{out_be_2.as_posix()}\t\n"
        f"clean\tclean-service\tclean-service\t{(tmp_path / 'repos' / 'clean-service').as_posix()}\tok\t0\t11\t{out_clean_1.as_posix()}\t\n",
        encoding="utf-8",
    )
    collect_run(home, "20261203-090000", kind="full")
    (home / "latest").write_text("20261203-090000\n", encoding="utf-8")
    (home / "latest-full").write_text("20261203-090000\n", encoding="utf-8")
    return home


async def test_tui_renders_toggles_new_and_persists_triage(tmp_path: Path) -> None:
    home = _build_two_run_environment(tmp_path)
    app = SecDashApp(secdash_home=home, check_updates_on_startup=False)

    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.pause()
        repos_tbl = app.query_one("#repos", DataTable)
        findings_tbl = app.query_one("#findings", DataTable)

        assert repos_tbl.row_count == 2
        assert findings_tbl.row_count == 3

        # Tecla 'n': mostrar únicamente el hallazgo nuevo de la corrida 2
        await pilot.press("n")
        await pilot.pause()
        assert findings_tbl.row_count == 1

        # Volver a todos los hallazgos
        await pilot.press("n")
        await pilot.pause()
        assert findings_tbl.row_count == 3

        # Tecla 'f': abrir TriageModal, escribir nota y guardar (Enter)
        await pilot.press("f")
        await pilot.pause()
        await pilot.press("m", "o", "c", "k", "enter")
        await pilot.pause()

        assert findings_tbl.row_count == 2
        triage_items = load_triage(home)
        assert len(triage_items) == 1
        saved_entry = next(iter(triage_items.values()))
        assert saved_entry.state == "false_positive"
        assert saved_entry.note == "mock"

        # Tecla 'h': mostrar también los ocultos por triage
        await pilot.press("h")
        await pilot.pause()
        assert findings_tbl.row_count == 3


async def test_tui_theme_cycle_global_screen_and_help(tmp_path: Path) -> None:
    home = _build_two_run_environment(tmp_path)
    app = SecDashApp(secdash_home=home, check_updates_on_startup=False)

    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.pause()
        initial_theme = app.theme
        await pilot.press("t")
        await pilot.pause()
        assert app.theme != initial_theme
        assert app.theme in THEME_CYCLE

        # Vista global ('g') y volver con Escape
        await pilot.press("g")
        await pilot.pause()
        global_rules = app.screen.query_one("#global-rules", DataTable)
        assert global_rules.row_count == 3
        await pilot.press("escape")
        await pilot.pause()

        # Ayuda ('?') y cerrar con Escape
        await pilot.press("?")
        await pilot.pause()
        await pilot.press("escape")
        await pilot.pause()


async def test_tui_scan_options_modal_full_and_custom_tools(tmp_path: Path) -> None:
    home = _build_two_run_environment(tmp_path)
    app = SecDashApp(secdash_home=home, check_updates_on_startup=False)

    async with app.run_test(size=(140, 42)) as pilot:
        await pilot.pause()

        # Pulsar 'r' abre ScanOptionsModal
        await pilot.press("r")
        await pilot.pause()
        assert isinstance(app.screen, ScanOptionsModal)

        tools_list = app.screen.query_one("#scan-tools-list", SelectionList)
        assert tools_list.disabled is True

        # Cambiar a selección personalizada habilita la lista con gitleaks preseleccionado
        app.screen.query_one("#rb-scan-custom", RadioButton).value = True
        await pilot.pause()
        assert tools_list.disabled is False
        assert list(tools_list.selected) == ["gitleaks"]

        # Cancelar con Escape vuelve a la pantalla principal
        await pilot.press("escape")
        await pilot.pause()
        assert not isinstance(app.screen, ScanOptionsModal)

        # Si hay una selección previa guardada en la sesión, se preselecciona al reabrir
        app._last_selected_tools = ["trivy", "semgrep"]
        await pilot.press("r")
        await pilot.pause()
        assert isinstance(app.screen, ScanOptionsModal)
        tools_list = app.screen.query_one("#scan-tools-list", SelectionList)
        assert tools_list.disabled is False
        assert set(tools_list.selected) == {"trivy", "semgrep"}
        await pilot.press("escape")
        await pilot.pause()
