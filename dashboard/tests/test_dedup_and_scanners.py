"""Pruebas de sincronización de escáneres, OSV-Scanner, Hadolint y deduplicación multi-escáner de CVEs."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from textual.widgets import DataTable, Select, Static

from secdash.collect import collect_run
from secdash.config import find_project_root
from secdash.dedup import deduplicate_findings
from secdash.filters import matches_finding, parse_filter
from secdash.models import Finding
from secdash.store import load_summary
from secdash.tui.app import SecDashApp


def test_root_and_bin_security_scan_scripts_are_in_sync_and_lf() -> None:
    root = find_project_root()
    bin_bytes = (root / "bin" / "security-scan.sh").read_bytes()
    root_bytes = (root / "security-scan.sh").read_bytes()
    assert bin_bytes == root_bytes, "security-scan.sh en raíz y bin/security-scan.sh deben ser idénticos"
    assert b"\r\n" not in bin_bytes, "bin/security-scan.sh debe mantener saltos de línea LF"
    text = bin_bytes.decode("utf-8")
    assert "OSV_IMAGE=" in text
    assert "HADOLINT_IMAGE=" in text
    assert "/out/summary.json" in text


def test_deduplicate_findings_merges_trivy_osv_and_npm_without_collapsing_distinct_cves() -> None:
    raw = [
        # CVE 1 en lodash (Trivy + OSV + npm-audit)
        Finding(
            id="trivy_cve1_id001",
            tool="trivy",
            scope="worktree",
            severity="MEDIUM",
            native_severity="MEDIUM",
            rule="CVE-2021-23337",
            file="package-lock.json",
            package="lodash",
            installed="4.17.19",
            fixed=None,
            title="Command Injection in lodash",
        ),
        Finding(
            id="osv_cve1_id00002",
            tool="osv-scanner",
            scope="worktree",
            severity="HIGH",
            native_severity="HIGH",
            rule="CVE-2021-23337",
            file="package-lock.json",
            package="lodash",
            installed="4.17.19",
            fixed="4.17.21",
            title="Command Injection in lodash",
            aliases=("CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"),
        ),
        # CVE 2 distinto en el mismo paquete lodash (Trivy + OSV)
        Finding(
            id="trivy_cve2_id003",
            tool="trivy",
            scope="worktree",
            severity="HIGH",
            native_severity="HIGH",
            rule="CVE-2020-8203",
            file="package-lock.json",
            package="lodash",
            installed="4.17.19",
            fixed="4.17.20",
            title="Prototype Pollution in lodash",
            aliases=("CVE-2020-8203", "GHSA-p6mc-m468-83gw"),
        ),
        # npm audit agrupa ambos GHSAs bajo una sola entrada de paquete lodash
        Finding(
            id="npm_lodash_id004",
            tool="npm-audit",
            scope="worktree",
            severity="HIGH",
            native_severity="HIGH",
            rule="lodash",
            file="package-lock.json",
            package="lodash",
            installed="<4.17.21",
            fixed="lodash@4.17.21",
            title="Command Injection (GHSA-35jh-r3h4-6jhm); Prototype Pollution (GHSA-p6mc-m468-83gw)",
        ),
        # Mismo CVE pero en OTRO subproyecto del monorepo (no debe fusionarse con el de raíz)
        Finding(
            id="trivy_other_lock",
            tool="trivy",
            scope="worktree",
            severity="HIGH",
            native_severity="HIGH",
            rule="CVE-2021-23337",
            file="frontend/package-lock.json",
            package="lodash",
            installed="4.17.19",
            fixed="4.17.21",
            title="Command Injection in lodash",
        ),
        # Paquete Python con normalización PEP 503 (Py_YAML vs py-yaml en uv.lock)
        Finding(
            id="trivy_pyyaml_001",
            tool="trivy",
            scope="worktree",
            severity="CRITICAL",
            native_severity="CRITICAL",
            rule="CVE-2020-14343",
            file="uv.lock",
            package="Py_YAML",
            installed="5.3.1",
            fixed="5.4",
            title="Arbitrary code execution in PyYAML",
        ),
        Finding(
            id="osv_pyyaml_00002",
            tool="osv-scanner",
            scope="worktree",
            severity="CRITICAL",
            native_severity="CRITICAL",
            rule="PYSEC-2021-142",
            file="uv.lock",
            package="py-yaml",
            installed="5.3.1",
            fixed="5.4",
            title="Arbitrary code execution in PyYAML",
            aliases=("CVE-2020-14343", "PYSEC-2021-142"),
        ),
        # Hallazgo de Hadolint (no es dependencia, debe pasar intacto)
        Finding(
            id="hadolint_dl3008",
            tool="hadolint",
            scope="worktree",
            severity="MEDIUM",
            native_severity="WARNING",
            rule="DL3008",
            file="Dockerfile",
            line=7,
            title="Pin versions in apt get install",
        ),
    ]

    deduped, merged_count = deduplicate_findings(raw)
    assert len(deduped) == 5
    assert merged_count == 3

    by_id = {f.id: f for f in deduped}
    assert "trivy_cve1_id001" in by_id
    assert "trivy_cve2_id003" in by_id
    assert "trivy_other_lock" in by_id
    assert "trivy_pyyaml_001" in by_id
    assert "hadolint_dl3008" in by_id

    cve1 = by_id["trivy_cve1_id001"]
    assert cve1.severity == "HIGH"  # Elevada desde OSV/npm-audit
    assert cve1.fixed == "4.17.21"  # Completado desde OSV
    assert cve1.detected_by == ("trivy", "osv-scanner", "npm-audit")
    assert "GHSA-35jh-r3h4-6jhm" in cve1.aliases

    cve2 = by_id["trivy_cve2_id003"]
    assert cve2.detected_by == ("trivy", "npm-audit")

    pyyaml = by_id["trivy_pyyaml_001"]
    assert pyyaml.detected_by == ("trivy", "osv-scanner")
    assert "PYSEC-2021-142" in pyyaml.aliases

    # Filtros por herramienta secundaria y por alias GHSA/PYSEC
    assert matches_finding(cve1, parse_filter("tool:osv")) is True
    assert matches_finding(cve1, parse_filter("tool:npm")) is True
    assert matches_finding(cve1, parse_filter("rule:ghsa-35jh")) is True
    assert matches_finding(pyyaml, parse_filter("pysec-2021-142")) is True


def test_embedded_node_report_builder_emits_osv_hadolint_and_deduplicates(tmp_path: Path) -> None:
    node_exe = shutil.which("node")
    if not node_exe:
        pytest.skip("Node.js no disponible localmente en el entorno de pruebas")

    script_text = (find_project_root() / "bin" / "security-scan.sh").read_text(encoding="utf-8")
    match = re.search(
        r"cat > \"\$RAW_DIR/to-markdown\.js\" <<'NODEJS'\n(.*?)\nNODEJS",
        script_text,
        re.DOTALL,
    )
    assert match is not None, "No se encontró el bloque embebido NODEJS en bin/security-scan.sh"

    out_dir = tmp_path / "out"
    raw_dir = out_dir / "raw"
    raw_dir.mkdir(parents=True)

    # Adaptar rutas '/out' del contenedor a la carpeta temporal local para probar el JS directamente
    js_source = (
        match.group(1)
        .replace("const RAW = '/out/raw';", f"const RAW = {json.dumps(raw_dir.as_posix())};")
        .replace("`/out/${tool.file}`", f"`{out_dir.as_posix()}/${{tool.file}}`")
        .replace("'/out/summary.md'", json.dumps((out_dir / "summary.md").as_posix()))
        .replace("'/out/summary.json'", json.dumps((out_dir / "summary.json").as_posix()))
    )
    js_file = raw_dir / "to-markdown.js"
    js_file.write_text(js_source, encoding="utf-8")

    (raw_dir / "trivy.json").write_text(
        json.dumps(
            {
                "Results": [
                    {
                        "Target": "package-lock.json",
                        "Vulnerabilities": [
                            {
                                "VulnerabilityID": "CVE-2024-4068",
                                "PkgName": "braces",
                                "InstalledVersion": "3.0.2",
                                "FixedVersion": "3.0.3",
                                "Severity": "HIGH",
                                "Title": "ReDoS in braces",
                                "References": ["https://github.com/advisories/GHSA-grv7-fg5c-xmjg"],
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (raw_dir / "gitleaks-history.json").write_text("[]", encoding="utf-8")
    (raw_dir / "gitleaks-worktree.json").write_text("[]", encoding="utf-8")
    (raw_dir / "semgrep.json").write_text(json.dumps({"results": [], "errors": []}), encoding="utf-8")
    (raw_dir / "npm-audit.json").write_text(
        json.dumps(
            {
                "metadata": {"vulnerabilities": {"high": 2, "total": 2}, "dependencies": {"total": 25}},
                "vulnerabilities": {
                    "braces": {
                        "name": "braces",
                        "severity": "high",
                        "isDirect": False,
                        "via": [
                            {
                                "title": "Uncontrolled resource consumption in braces",
                                "url": "https://github.com/advisories/GHSA-grv7-fg5c-xmjg",
                            }
                        ],
                        "range": "<3.0.3",
                        "fixAvailable": True,
                    },
                    "micromatch": {
                        "name": "micromatch",
                        "severity": "high",
                        "isDirect": True,
                        "via": ["braces"],
                        "range": "*",
                        "fixAvailable": True,
                    },
                },
            }
        ),
        encoding="utf-8",
    )
    (raw_dir / "osv-scanner.json").write_text(
        json.dumps(
            {
                "results": [
                    {
                        "source": {"path": "/src/package-lock.json", "type": "lockfile"},
                        "packages": [
                            {
                                "package": {"name": "braces", "version": "3.0.2", "ecosystem": "npm"},
                                "groups": [
                                    {
                                        "ids": ["GHSA-grv7-fg5c-xmjg"],
                                        "aliases": ["CVE-2024-4068", "GHSA-grv7-fg5c-xmjg"],
                                        "max_severity": "7.5",
                                    }
                                ],
                                "vulnerabilities": [
                                    {
                                        "id": "GHSA-grv7-fg5c-xmjg",
                                        "summary": "Uncontrolled resource consumption in braces",
                                        "affected": [
                                            {
                                                "package": {"name": "braces"},
                                                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "3.0.3"}]}],
                                            }
                                        ],
                                    }
                                ],
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    (raw_dir / "hadolint.json").write_text(
        json.dumps(
            [
                {
                    "code": "DL3006",
                    "file": "/src/Dockerfile",
                    "line": 1,
                    "level": "warning",
                    "message": "Always tag the version of an image explicitly",
                },
                {
                    "code": "DL3059",
                    "file": "/src/Dockerfile",
                    "line": 4,
                    "level": "style",
                    "message": "Multiple consecutive RUN instructions",
                },
            ]
        ),
        encoding="utf-8",
    )

    env = os.environ.copy()
    env.update(
        {
            "SCRIPT_VERSION": "1.2.0",
            "REPO_NAME": "demo-fullstack",
            "BRANCH": "main",
            "COMMIT": "1234abcd",
            "DIRTY": "no",
            "SCANNED_AT": "2026-12-04 18:30:00",
            "SCANNED_AT_ISO": "2026-12-04T18:30:00-0300",
            "STATUS_TRIVY": "ok",
            "STATUS_GITLEAKS": "ok",
            "STATUS_SEMGREP": "ok",
            "STATUS_NPM": "ok",
            "STATUS_OSV": "ok",
            "STATUS_HADOLINT": "ok",
            "DOCKERFILE_COUNT": "1",
            "NPM_LOCKFILE": "package-lock.json",
        }
    )
    proc = subprocess.run([node_exe, str(js_file)], env=env, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr

    assert (out_dir / "osv-scanner.md").is_file()
    assert (out_dir / "hadolint.md").is_file()
    assert (out_dir / "summary.json").is_file()

    scan, err = load_summary(out_dir)
    assert err is None
    assert scan is not None
    tool_ids = [t.id for t in scan.tools]
    assert tool_ids == ["trivy", "gitleaks", "semgrep", "npm-audit", "osv-scanner", "hadolint"]
    # 1 CVE deduplicado (braces) + 2 hallazgos de Hadolint = 3 hallazgos únicos
    assert scan.total_findings == 3
    assert scan.deduplicated_count == 2

    braces = next(f for f in scan.findings if f.package == "braces")
    assert braces.rule == "CVE-2024-4068"
    assert braces.detected_by == ("trivy", "osv-scanner", "npm-audit")
    assert "GHSA-grv7-fg5c-xmjg" in braces.aliases

    style_finding = next(f for f in scan.findings if f.rule == "DL3059")
    assert style_finding.severity == "INFO"


async def test_tui_displays_corroborated_tools_and_new_markdown_reports(tmp_path: Path) -> None:
    home = tmp_path / "secdash_home"
    out_dir = tmp_path / "repos" / "py-docker-app" / "analysis" / "main_20261204-120000"
    out_dir.mkdir(parents=True)
    (out_dir / "summary.md").write_text("# Summary\n", encoding="utf-8")
    (out_dir / "osv-scanner.md").write_text("# OSV\n", encoding="utf-8")
    (out_dir / "hadolint.md").write_text("# Hadolint\n", encoding="utf-8")

    payload = {
        "schema_version": 1,
        "generator": {"name": "security-scan.sh", "version": "1.2.0"},
        "repo": {"name": "py-docker-app", "branch": "main", "commit": "cafebabe", "dirty": False},
        "scanned_at": "2026-12-04 12:00:00",
        "scanned_at_iso": "2026-12-04T12:00:00-0300",
        "tools": [
            {"id": "trivy", "label": "Trivy", "status": "ok", "report": "trivy.md", "total": 1},
            {"id": "osv-scanner", "label": "OSV-Scanner", "status": "ok", "report": "osv-scanner.md", "total": 1},
            {"id": "hadolint", "label": "Hadolint", "status": "ok", "report": "hadolint.md", "total": 1},
        ],
        "totals": {
            "findings": 2,
            "raw_findings": 3,
            "deduplicated": 1,
            "by_severity": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 1, "LOW": 0, "INFO": 0},
        },
        "findings": [
            {
                "id": "1111222233334444",
                "tool": "trivy",
                "scope": "worktree",
                "severity": "HIGH",
                "native_severity": "HIGH",
                "rule": "CVE-2023-45803",
                "file": "uv.lock",
                "line": None,
                "title": "urllib3 request body not stripped after redirect",
                "commit": None,
                "package": "urllib3",
                "installed": "2.0.2",
                "fixed": "2.0.7",
                "detected_by": ["trivy", "osv-scanner"],
                "aliases": ["CVE-2023-45803", "GHSA-g4mx-q9vg-27p4"],
            },
            {
                "id": "5555666677778888",
                "tool": "hadolint",
                "scope": "worktree",
                "severity": "MEDIUM",
                "native_severity": "WARNING",
                "rule": "DL3008",
                "file": "Dockerfile",
                "line": 5,
                "title": "Pin versions in apt get install",
                "commit": None,
                "package": None,
                "installed": None,
                "fixed": None,
            },
        ],
    }
    (out_dir / "summary.json").write_text(json.dumps(payload), encoding="utf-8")

    run_id = "20261204-120000"
    run_dir = home / "runs" / run_id
    run_dir.mkdir(parents=True)
    (run_dir / "run.tsv").write_text(
        "repo_id\tname\trel_path\thost_path\tstatus\texit_code\tduration_s\tout_dir\tlog\n"
        f"py-docker-app\tpy-docker-app\tpy-docker-app\t{(tmp_path / 'repos' / 'py-docker-app').as_posix()}\tok\t0\t18\t{out_dir.as_posix()}\t\n",
        encoding="utf-8",
    )
    collect_run(home, run_id, kind="full")
    (home / "latest").write_text(f"{run_id}\n", encoding="utf-8")
    (home / "latest-full").write_text(f"{run_id}\n", encoding="utf-8")

    app = SecDashApp(secdash_home=home)
    async with app.run_test(size=(145, 42)) as pilot:
        await pilot.pause()
        banner_text = str(app.query_one("#repo-banner", Static).render())
        assert "OSV-Scanner" in banner_text
        assert "Hadolint" in banner_text
        assert "-1 CVE dup. fusionados" in banner_text

        detail_text = str(app.query_one("#detail", Static).render())
        assert "corroborado por: osv-scanner" in detail_text
        assert "GHSA-g4mx-q9vg-27p4" in detail_text

        findings_tbl = app.query_one("#findings", DataTable)
        assert findings_tbl.row_count == 2
        row0 = findings_tbl.get_row_at(0)
        assert row0[1] == "trivy +1"

        report_select = app.query_one("#report-select", Select)
        option_values = [opt[1] for opt in report_select._options]  # noqa: SLF001
        assert "osv-scanner.md" in option_values
        assert "hadolint.md" in option_values
