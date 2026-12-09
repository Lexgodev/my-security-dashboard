"""Pruebas unitarias, de CLI y TUI headless para la verificación de versiones (`secdash.toolcheck`)."""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from textual.widgets import DataTable

from secdash import cli, toolcheck
from secdash.config import load_config
from secdash.toolcheck import (
    DockerToolSpec,
    ToolCheckReport,
    ToolVersionItem,
    _LocalImageMetadata,
    check_all_tools,
    is_remote_version_newer,
    normalize_version_str,
    parse_docker_image_ref,
    parse_semver_tuple,
)
from secdash.tui.app import SecDashApp
from secdash.tui.screens import ToolUpdatesModal
from secdash.tui.widgets import ToolStatusBar


def test_parse_docker_image_ref_variants() -> None:
    assert parse_docker_image_ref("node:alpine") == ("docker.io", "library/node", "alpine")
    assert parse_docker_image_ref("composer") == ("docker.io", "library/composer", "latest")
    assert parse_docker_image_ref("aquasec/trivy:latest") == ("docker.io", "aquasec/trivy", "latest")
    assert parse_docker_image_ref("ghcr.io/google/osv-scanner:v2.7.1") == (
        "ghcr.io",
        "google/osv-scanner",
        "v2.7.1",
    )
    assert parse_docker_image_ref("localhost:5000/sec/custom:1.0@sha256:abcdef") == (
        "localhost:5000",
        "sec/custom",
        "1.0",
    )


def test_semver_comparison_and_normalization() -> None:
    assert normalize_version_str("Version: v0.77.0\n") == "0.77.0"
    assert normalize_version_str("Haskell Dockerfile Linter 2.16.1") == "2.16.1"
    assert parse_semver_tuple("v1.188.0") == (1, 188, 0)
    assert parse_semver_tuple("1.188.0-rc1") is None
    assert is_remote_version_newer("1.187.0", "v1.188.0") is True
    assert is_remote_version_newer("0.77.0", "0.77.0") is False
    assert is_remote_version_newer("2.11.3", "2.10.9") is False


def test_config_reads_custom_images_and_check_flag(tmp_path: Path) -> None:
    home = tmp_path / "secdash_home"
    home.mkdir()
    (home / "config").write_text(
        'TRIVY_IMAGE="ghcr.io/aquasecurity/trivy:0.77.0"\n'
        'CHECK_TOOL_UPDATES="no"\n',
        encoding="utf-8",
    )
    cfg = load_config(home)
    assert cfg.check_tool_updates is False
    assert cfg.docker_images["trivy"] == "ghcr.io/aquasecurity/trivy:0.77.0"
    assert cfg.docker_images["semgrep"] == "semgrep/semgrep:latest"


def test_check_all_tools_detects_outdated_missing_and_upstream_ahead(tmp_path: Path) -> None:
    home = tmp_path / "secdash_home"
    cfg = load_config(home)

    def fake_inspect(image_ref: str, spec: DockerToolSpec) -> _LocalImageMetadata:
        if spec.id == "hadolint":
            return _LocalImageMetadata(present=False)
        if spec.id == "trivy":
            return _LocalImageMetadata(
                present=True,
                digests={"sha256:1111111111111111"},
                primary_digest="sha256:1111111111111111",
                detected_version="0.76.0",
            )
        if spec.id == "semgrep":
            return _LocalImageMetadata(
                present=True,
                digests={"sha256:2222222222222222"},
                primary_digest="sha256:2222222222222222",
                detected_version="1.187.0",
            )
        return _LocalImageMetadata(
            present=True,
            digests={"sha256:aaaaaaaaaaaaaaaa"},
            primary_digest="sha256:aaaaaaaaaaaaaaaa",
            detected_version="1.0.0",
        )

    def fake_remote_oci(image_ref: str, *, timeout: float = 5.0) -> tuple[str | None, set[str]]:
        if "trivy" in image_ref:
            return "sha256:9999999999999999", {"sha256:9999999999999999"}
        if "semgrep" in image_ref:
            return "sha256:2222222222222222", {"sha256:2222222222222222"}
        return "sha256:aaaaaaaaaaaaaaaa", {"sha256:aaaaaaaaaaaaaaaa"}

    def fake_child_digests(image_ref: str, *, timeout: float = 5.0) -> set[str]:
        return set()

    def fake_gh_release(repo: str, *, timeout: float = 5.0) -> str | None:
        if repo == "aquasecurity/trivy":
            return "0.77.0"
        if repo == "semgrep/semgrep":
            return "1.188.0"
        return "1.0.0"

    progress_events: list[tuple[int, int, str]] = []

    with (
        patch.object(toolcheck.shutil, "which", return_value="/usr/bin/mock"),
        patch.object(toolcheck, "_run_quiet_cmd", return_value=(0, "27.4.0")),
        patch.object(toolcheck, "_inspect_local_docker_image", side_effect=fake_inspect),
        patch.object(toolcheck, "fetch_remote_oci_digests", side_effect=fake_remote_oci),
        patch.object(toolcheck, "fetch_remote_child_digests", side_effect=fake_child_digests),
        patch.object(toolcheck, "fetch_github_latest_release", side_effect=fake_gh_release),
        patch.object(toolcheck, "fetch_pypi_latest_version", return_value="0.0.1"),
    ):
        report = check_all_tools(
            cfg,
            on_progress=lambda s, t, lbl: progress_events.append((s, t, lbl)),
            probe_containers=False,
        )

    assert len(progress_events) >= 8
    by_id = {it.id: it for it in report.items}
    assert by_id["trivy"].status == "update_available"
    assert by_id["hadolint"].status == "not_pulled"
    assert by_id["semgrep"].status == "upstream_ahead"
    assert by_id["gitleaks"].status == "up_to_date"
    assert report.pullable_images == ["aquasec/trivy:latest", "hadolint/hadolint:latest"]

    headline, tone = report.summary_headline()
    assert tone == "warn"
    assert "Actualizaciones disponibles" in headline
    assert (home / "tool-check-last.json").is_file()


def test_cli_tools_json_output(tmp_path: Path, capsys: object) -> None:
    fake_report = ToolCheckReport(
        checked_at_iso="2026-12-09T11:00:00-03:00",
        docker_available=True,
        docker_daemon_running=True,
        items=[
            ToolVersionItem(
                id="trivy",
                label="Trivy",
                kind="docker",
                role="CVEs",
                target="aquasec/trivy:latest",
                status="up_to_date",
                local_version="0.77.0",
                latest_version="0.77.0",
            )
        ],
    )
    with (
        patch.dict("os.environ", {"SECDASH_HOME": tmp_path.as_posix()}),
        patch.object(cli, "check_all_tools", return_value=fake_report),
    ):
        rc = cli.main(["tools", "--json"])
    assert rc == 0
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    parsed = json.loads(captured.out)
    assert parsed["all_up_to_date"] is True
    assert parsed["items"][0]["id"] == "trivy"


async def test_tui_startup_tool_status_bar_and_modal(tmp_path: Path) -> None:
    fake_report = ToolCheckReport(
        checked_at_iso="2026-12-09T11:00:00-03:00",
        docker_available=True,
        docker_daemon_running=True,
        items=[
            ToolVersionItem(
                id="trivy",
                label="Trivy",
                kind="docker",
                role="CVEs",
                target="aquasec/trivy:latest",
                status="up_to_date",
                local_version="0.77.0",
                latest_version="0.77.0",
                detail="Imagen sincronizada",
            ),
            ToolVersionItem(
                id="semgrep",
                label="Semgrep",
                kind="docker",
                role="SAST",
                target="semgrep/semgrep:latest",
                status="update_available",
                local_version="1.187.0",
                latest_version="1.188.0",
                detail="Nuevo digest en registro",
            ),
        ],
    )

    def fake_check(cfg: object, *, on_progress: object = None, probe_containers: bool = True) -> ToolCheckReport:
        if callable(on_progress):
            on_progress(1, 2, "Trivy")
            on_progress(2, 2, "Semgrep")
        return fake_report

    with patch("secdash.tui.app.check_all_tools", side_effect=fake_check):
        app = SecDashApp(secdash_home=tmp_path / "home", check_updates_on_startup=True)
        async with app.run_test(size=(140, 42)) as pilot:
            await pilot.pause(0.15)
            bar = app.query_one("#tool-status-bar", ToolStatusBar)
            assert bar.has_class("-warn")
            assert app.tool_report is not None
            assert len(app.tool_report.outdated_docker) == 1

            # Abrir el modal de herramientas con 'u'
            await pilot.press("u")
            await pilot.pause()
            assert isinstance(app.screen, ToolUpdatesModal)
            tbl = app.screen.query_one("#tools-table", DataTable)
            assert tbl.row_count == 2

            # Cerrar modal con Escape
            await pilot.press("escape")
            await pilot.pause()
            assert not isinstance(app.screen, ToolUpdatesModal)
