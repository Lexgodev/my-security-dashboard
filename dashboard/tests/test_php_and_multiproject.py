"""Pruebas de soporte PHP (composer audit) y auditoría multi-carpeta de proyectos Node.js / PHP."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest
from textual.widgets import Select

from secdash.config import find_project_root, resolve_git_bash
from secdash.dedup import deduplicate_findings, extract_advisory_aliases
from secdash.filters import matches_finding, parse_filter
from secdash.models import Finding
from secdash.store import load_summary

SCAN_SCRIPT = find_project_root() / "bin" / "security-scan.sh"


def _script_text() -> str:
    return SCAN_SCRIPT.read_text(encoding="utf-8")


def _bash_exe() -> str:
    exe = resolve_git_bash(None)
    if not exe or not Path(exe).exists():
        found = shutil.which("bash")
        if not found:
            pytest.skip("Bash no disponible en el entorno de pruebas")
        exe = found
    return exe


# --------------------------------------------------------------------------------------
# Script: sincronización y configuración
# --------------------------------------------------------------------------------------


def test_scan_script_declares_composer_and_multiproject_settings() -> None:
    text = _script_text()
    assert "COMPOSER_IMAGE=" in text
    assert "MAX_AUDIT_DIRS=" in text
    assert "composer audit --locked --format=json" in text
    assert "composer.lock" in text
    # Las carpetas de dependencias se podan, pero NO test/tests/examples/fixtures
    assert "-name vendor" in text
    for forbidden in ("-name test ", "-name tests", "-name examples", "-name fixtures", "-name example "):
        assert forbidden not in text


def test_config_example_and_run_all_know_composer_image() -> None:
    root = find_project_root()
    assert "COMPOSER_IMAGE=" in (root / "config" / "config.example").read_text(encoding="utf-8")
    assert "MAX_AUDIT_DIRS=" in (root / "config" / "config.example").read_text(encoding="utf-8")
    run_all = (root / "bin" / "run-all.sh").read_text(encoding="utf-8")
    assert run_all.count("COMPOSER_IMAGE") >= 3  # default, pull_images y export al escáner
    assert "MAX_AUDIT_DIRS" in run_all


# --------------------------------------------------------------------------------------
# Script: descubrimiento multi-carpeta (bloque bash real extraído del script)
# --------------------------------------------------------------------------------------


def _touch(base: Path, rel: str, content: str = "{}") -> None:
    path = base / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _run_discovery(repo: Path, tmp_path: Path, max_dirs: int = 50) -> tuple[dict[str, dict], dict[str, dict]]:
    match = re.search(r"# >>> project-discovery\n(.*?)# <<< project-discovery", _script_text(), re.DOTALL)
    assert match is not None, "Faltan los marcadores project-discovery en security-scan.sh"
    harness = (
        "set -u\n"
        f'REPO_ROOT="{repo.as_posix()}"\n'
        "ANALYSIS_DIR_NAME=analysis\n"
        f"MAX_AUDIT_DIRS={max_dirs}\n"
        f"{match.group(1)}\n"
        "printf '@@NODE\\n%s\\n@@PHP\\n%s\\n' \"$NODE_PROJECTS\" \"$PHP_PROJECTS\"\n"
    )
    script = tmp_path / "harness.sh"
    script.write_bytes(harness.encode("utf-8"))
    proc = subprocess.run(
        [_bash_exe(), script.as_posix()],
        capture_output=True,
        text=True,
        check=False,
        env={**os.environ, "MSYS_NO_PATHCONV": "1"},
    )
    assert proc.returncode == 0, proc.stderr
    sections: dict[str, dict[str, dict]] = {"NODE": {}, "PHP": {}}
    current = ""
    for raw_line in proc.stdout.splitlines():
        line = raw_line.rstrip("\r")
        if line == "@@NODE":
            current = "NODE"
        elif line == "@@PHP":
            current = "PHP"
        elif line.strip():
            d, lock, action, note = line.split("\t")
            sections[current][d] = {"lock": lock, "action": action, "note": note}
    return sections["NODE"], sections["PHP"]


def test_discovery_finds_nested_projects_and_keeps_test_and_example_folders(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    # Node
    _touch(repo, "package.json")
    _touch(repo, "package-lock.json")
    _touch(repo, "frontend/package.json")
    _touch(repo, "frontend/package-lock.json")
    _touch(repo, "tests/fixtures/app/package.json")
    _touch(repo, "tests/fixtures/app/package-lock.json")
    _touch(repo, "examples/demo/package.json")  # sin lock: cubierto por el lock de la raíz (workspace)
    _touch(repo, "node_modules/dep/package.json")
    _touch(repo, "vendor/x/package.json")
    _touch(repo, "analysis/old/package.json")
    # PHP
    _touch(repo, "api/composer.json")
    _touch(repo, "api/composer.lock")
    _touch(repo, "examples/php-demo/composer.json")
    _touch(repo, "examples/php-demo/composer.lock")
    _touch(repo, "tests/php/composer.json")
    _touch(repo, "tests/php/composer.lock")
    _touch(repo, "tools/composer.json")  # sin lock y sin ancestro con lock
    _touch(repo, "vendor/pkg/composer.json")

    node, php = _run_discovery(repo, tmp_path)

    assert node["."] == {"lock": "package-lock.json", "action": "audit", "note": "-"}
    assert node["frontend"]["action"] == "audit"
    assert node["frontend"]["lock"] == "frontend/package-lock.json"
    # Las carpetas test/examples NO se excluyen
    assert node["tests/fixtures/app"]["action"] == "audit"
    assert node["examples/demo"]["action"] == "covered"
    assert node["examples/demo"]["note"] == "package-lock.json"
    # Carpetas de dependencias / generadas sí se podan
    assert not any(d.startswith(("node_modules", "vendor", "analysis")) for d in node)

    assert php["api"] == {"lock": "api/composer.lock", "action": "audit", "note": "-"}
    assert php["examples/php-demo"]["action"] == "audit"
    assert php["tests/php"]["action"] == "audit"
    assert php["tools"]["action"] == "skipped"
    assert php["tools"]["note"] == "no lockfile"
    assert not any(d.startswith("vendor") for d in php)


def test_discovery_without_root_manifest_marks_project_without_lock_as_skipped(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    _touch(repo, "svc/package.json")
    node, php = _run_discovery(repo, tmp_path)
    assert node["svc"]["action"] == "skipped"
    assert php == {}


def test_discovery_respects_max_audit_dirs(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    for name in ("api", "examples/php-demo", "tests/php"):
        _touch(repo, f"{name}/composer.json")
        _touch(repo, f"{name}/composer.lock")
    _, php = _run_discovery(repo, tmp_path, max_dirs=2)
    actions = [php[d]["action"] for d in sorted(php)]
    assert actions.count("audit") == 2
    skipped = [v for v in php.values() if v["action"] == "skipped"]
    assert len(skipped) == 1
    assert "MAX_AUDIT_DIRS" in skipped[0]["note"]


# --------------------------------------------------------------------------------------
# Deduplicación (Python) y filtros
# --------------------------------------------------------------------------------------


def test_pksa_ids_are_extracted_and_normalized() -> None:
    assert extract_advisory_aliases("see PKSA-abcd-efgh-ijkl and CVE-2024-1111") == (
        "CVE-2024-1111",
        "PKSA-ABCD-EFGH-IJKL",
    )


def test_deduplicate_merges_composer_audit_with_trivy_and_osv_in_subfolder() -> None:
    raw = [
        Finding(
            id="trivy_sym_000001",
            tool="trivy",
            scope="worktree",
            severity="HIGH",
            native_severity="HIGH",
            rule="CVE-2024-1111",
            file="api/composer.lock",
            package="symfony/http-kernel",
            installed="5.4.0",
            fixed="5.4.20",
            title="Command injection",
            aliases=("CVE-2024-1111", "GHSA-aaaa-bbbb-cccc"),
        ),
        Finding(
            id="comp_sym_0000002",
            tool="composer-audit",
            scope="worktree",
            severity="INFO",
            native_severity="UNKNOWN",
            rule="CVE-2024-1111",
            file="api/composer.lock",
            package="Symfony/Http-Kernel",
            installed="v5.4.0",
            title="Command injection",
            aliases=("CVE-2024-1111", "GHSA-aaaa-bbbb-cccc", "PKSA-ABCD-EFGH-IJKL"),
        ),
        Finding(
            id="osv_sym_00000003",
            tool="osv-scanner",
            scope="worktree",
            severity="HIGH",
            native_severity="HIGH",
            rule="CVE-2024-1111",
            file="api/composer.lock",
            package="symfony/http-kernel",
            installed="5.4.0",
            fixed="5.4.20",
            title="Command injection",
            aliases=("CVE-2024-1111", "GHSA-aaaa-bbbb-cccc"),
        ),
        # Mismo paquete en otro proyecto PHP: no debe fusionarse
        Finding(
            id="comp_other_00004",
            tool="composer-audit",
            scope="worktree",
            severity="HIGH",
            native_severity="HIGH",
            rule="CVE-2024-1111",
            file="examples/php-demo/composer.lock",
            package="symfony/http-kernel",
            title="Command injection",
            aliases=("CVE-2024-1111",),
        ),
    ]
    deduped, merged = deduplicate_findings(raw)
    assert merged == 2
    assert len(deduped) == 2
    primary = next(f for f in deduped if f.file == "api/composer.lock")
    assert primary.id == "trivy_sym_000001"
    assert primary.detected_by == ("trivy", "osv-scanner", "composer-audit")
    assert "PKSA-ABCD-EFGH-IJKL" in primary.aliases
    assert matches_finding(primary, parse_filter("tool:composer")) is True
    assert matches_finding(primary, parse_filter("pksa-abcd")) is True


# --------------------------------------------------------------------------------------
# Builder JS embebido: npm multi-proyecto + composer-audit
# --------------------------------------------------------------------------------------


def _write_json(path: Path, data: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding="utf-8")


def _run_builder(tmp_path: Path, extra_env: dict[str, str]) -> Path:
    node_exe = shutil.which("node")
    if not node_exe:
        pytest.skip("Node.js no disponible localmente en el entorno de pruebas")

    match = re.search(r"cat > \"\$RAW_DIR/to-markdown\.js\" <<'NODEJS'\n(.*?)\nNODEJS", _script_text(), re.DOTALL)
    assert match is not None
    out_dir = tmp_path / "out"
    raw_dir = out_dir / "raw"
    js_source = (
        match.group(1)
        .replace("const RAW = '/out/raw';", f"const RAW = {json.dumps(raw_dir.as_posix())};")
        .replace("`/out/${tool.file}`", f"`{out_dir.as_posix()}/${{tool.file}}`")
        .replace("'/out/summary.md'", json.dumps((out_dir / "summary.md").as_posix()))
        .replace("'/out/summary.json'", json.dumps((out_dir / "summary.json").as_posix()))
    )
    js_file = raw_dir / "to-markdown.js"
    js_file.write_text(js_source, encoding="utf-8")
    env = os.environ.copy()
    env.update(
        {
            "SCRIPT_VERSION": "1.3.0",
            "REPO_NAME": "demo-polyglot",
            "BRANCH": "main",
            "COMMIT": "1234abcd",
            "DIRTY": "no",
            "SCANNED_AT": "2026-12-09 08:00:00",
            "SCANNED_AT_ISO": "2026-12-09T08:00:00-0300",
            "STATUS_TRIVY": "ok",
            "STATUS_GITLEAKS": "ok",
            "STATUS_SEMGREP": "ok",
            "STATUS_OSV": "ok",
            "DOCKERFILE_COUNT": "0",
            **extra_env,
        }
    )
    proc = subprocess.run([node_exe, str(js_file)], env=env, capture_output=True, text=True, check=False)
    assert proc.returncode == 0, proc.stderr
    return out_dir


def _prepare_polyglot_raw(raw_dir: Path) -> None:
    _write_json(
        raw_dir / "trivy.json",
        {
            "Results": [
                {
                    "Target": "api/composer.lock",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2024-1111",
                            "PkgName": "symfony/http-kernel",
                            "InstalledVersion": "5.4.0",
                            "FixedVersion": "5.4.20",
                            "Severity": "HIGH",
                            "Title": "Command injection in http-kernel",
                            "References": ["https://github.com/advisories/GHSA-aaaa-bbbb-cccc"],
                        }
                    ],
                },
                {
                    "Target": "frontend/package-lock.json",
                    "Vulnerabilities": [
                        {
                            "VulnerabilityID": "CVE-2021-23337",
                            "PkgName": "lodash",
                            "InstalledVersion": "4.17.19",
                            "FixedVersion": "4.17.21",
                            "Severity": "HIGH",
                            "Title": "Command Injection in lodash",
                            "References": ["https://github.com/advisories/GHSA-35jh-r3h4-6jhm"],
                        }
                    ],
                },
            ]
        },
    )
    (raw_dir / "gitleaks-history.json").write_text("[]", encoding="utf-8")
    (raw_dir / "gitleaks-worktree.json").write_text("[]", encoding="utf-8")
    _write_json(raw_dir / "semgrep.json", {"results": [], "errors": []})

    # npm: raíz sin vulnerabilidades, frontend con lodash, examples/demo cubierto por la raíz
    (raw_dir / "npm-audit-projects.tsv").write_text(
        ".\tpackage-lock.json\tok\t01_root\t-\n"
        "frontend\tfrontend/package-lock.json\tok\t02_frontend\t-\n"
        "examples/demo\t-\tcovered\t03_examples_demo\tpackage-lock.json\n",
        encoding="utf-8",
    )
    _write_json(
        raw_dir / "npm-audit" / "01_root.json",
        {"metadata": {"vulnerabilities": {"total": 0}, "dependencies": {"total": 10}}, "vulnerabilities": {}},
    )
    _write_json(
        raw_dir / "npm-audit" / "02_frontend.json",
        {
            "metadata": {"vulnerabilities": {"high": 1, "total": 1}, "dependencies": {"total": 40}},
            "vulnerabilities": {
                "lodash": {
                    "name": "lodash",
                    "severity": "high",
                    "isDirect": True,
                    "via": [
                        {
                            "title": "Command Injection in lodash",
                            "url": "https://github.com/advisories/GHSA-35jh-r3h4-6jhm",
                        }
                    ],
                    "range": "<4.17.21",
                    "fixAvailable": True,
                }
            },
        },
    )

    # composer: api con 2 advisories (+1 abandonado), tests/php limpio, tools omitido
    (raw_dir / "composer-audit-projects.tsv").write_text(
        "api\tapi/composer.lock\tok\t01_api\t-\n"
        "tests/php\ttests/php/composer.lock\tok\t02_tests_php\t-\n"
        "tools\t-\tskipped\t03_tools\tno lockfile\n",
        encoding="utf-8",
    )
    _write_json(
        raw_dir / "composer-audit" / "01_api.json",
        {
            "advisories": {
                "symfony/http-kernel": [
                    {
                        "advisoryId": "PKSA-abcd-efgh-ijkl",
                        "packageName": "symfony/http-kernel",
                        "affectedVersions": ">=5.4.0,<5.4.20",
                        "title": "Command injection in http-kernel",
                        "cve": "CVE-2024-1111",
                        "link": "https://symfony.com/cve-2024-1111",
                        "reportedAt": "2024-01-01 00:00:00",
                        "sources": [{"name": "GitHub", "remoteId": "GHSA-aaaa-bbbb-cccc"}],
                        "severity": "high",
                    }
                ],
                "guzzlehttp/psr7": [
                    {
                        "advisoryId": "PKSA-wxyz-1234-5678",
                        "packageName": "guzzlehttp/psr7",
                        "affectedVersions": "<2.1.1",
                        "title": "Improper header validation in psr7",
                        "cve": None,
                        "link": "https://github.com/advisories/GHSA-dddd-eeee-ffff",
                        "sources": [{"name": "GitHub", "remoteId": "GHSA-dddd-eeee-ffff"}],
                    }
                ],
            },
            "abandoned": {"swiftmailer/swiftmailer": "symfony/mailer"},
        },
    )
    _write_json(
        raw_dir / "composer-audit" / "01_api.lock.json",
        {
            "packages": [
                {"name": "symfony/http-kernel", "version": "v5.4.0"},
                {"name": "guzzlehttp/psr7", "version": "2.0.0"},
            ],
            "packages-dev": [],
        },
    )
    _write_json(raw_dir / "composer-audit" / "02_tests_php.json", {"advisories": []})
    _write_json(raw_dir / "composer-audit" / "02_tests_php.lock.json", {"packages": [], "packages-dev": []})

    _write_json(
        raw_dir / "osv-scanner.json",
        {
            "results": [
                {
                    "source": {"path": "/src/api/composer.lock", "type": "lockfile"},
                    "packages": [
                        {
                            "package": {"name": "symfony/http-kernel", "version": "5.4.0", "ecosystem": "Packagist"},
                            "groups": [
                                {
                                    "ids": ["GHSA-aaaa-bbbb-cccc"],
                                    "aliases": ["CVE-2024-1111", "GHSA-aaaa-bbbb-cccc"],
                                    "max_severity": "7.5",
                                }
                            ],
                            "vulnerabilities": [
                                {
                                    "id": "GHSA-aaaa-bbbb-cccc",
                                    "summary": "Command injection in http-kernel",
                                    "affected": [
                                        {
                                            "package": {"name": "symfony/http-kernel"},
                                            "ranges": [{"events": [{"introduced": "0"}, {"fixed": "5.4.20"}]}],
                                        }
                                    ],
                                }
                            ],
                        }
                    ],
                }
            ]
        },
    )


def test_builder_handles_multiple_node_projects_and_composer_audit(tmp_path: Path) -> None:
    raw_dir = tmp_path / "out" / "raw"
    raw_dir.mkdir(parents=True)
    _prepare_polyglot_raw(raw_dir)
    out_dir = _run_builder(tmp_path, {"STATUS_NPM": "ok", "STATUS_COMPOSER": "ok", "STATUS_HADOLINT": "not-applicable"})

    npm_md = (out_dir / "npm-audit.md").read_text(encoding="utf-8")
    assert "frontend/package-lock.json" in npm_md
    assert "examples/demo" in npm_md and "covered" in npm_md

    composer_md = (out_dir / "composer-audit.md").read_text(encoding="utf-8")
    assert "api/composer.lock" in composer_md
    assert "guzzlehttp/psr7" in composer_md
    assert "swiftmailer/swiftmailer" in composer_md  # paquete abandonado (informativo)
    assert "no lockfile" in composer_md

    scan, err = load_summary(out_dir)
    assert err is None and scan is not None
    assert [t.id for t in scan.tools] == ["trivy", "gitleaks", "semgrep", "npm-audit", "composer-audit", "osv-scanner"]
    tools = {t.id: t for t in scan.tools}
    assert tools["npm-audit"].total == 1
    assert tools["composer-audit"].total == 2
    assert tools["composer-audit"].report == "composer-audit.md"

    # 6 hallazgos crudos (trivy 2 + osv 1 + composer 2 + npm 1) -> 3 únicos
    assert scan.total_findings == 3
    assert scan.deduplicated_count == 3

    symfony = next(f for f in scan.findings if f.package == "symfony/http-kernel")
    assert symfony.file == "api/composer.lock"
    assert symfony.detected_by == ("trivy", "osv-scanner", "composer-audit")
    assert {"CVE-2024-1111", "GHSA-aaaa-bbbb-cccc", "PKSA-ABCD-EFGH-IJKL"} <= set(symfony.aliases)
    assert symfony.severity == "HIGH"

    guzzle = next(f for f in scan.findings if f.package == "guzzlehttp/psr7")
    assert guzzle.tool == "composer-audit"
    assert guzzle.severity == "INFO"  # Composer no informó severidad
    assert guzzle.installed == "2.0.0"
    assert guzzle.file == "api/composer.lock"

    lodash = next(f for f in scan.findings if f.package == "lodash")
    assert lodash.file == "frontend/package-lock.json"
    assert lodash.detected_by == ("trivy", "npm-audit")


def test_builder_marks_composer_as_not_applicable_or_skipped(tmp_path: Path) -> None:
    raw_dir = tmp_path / "out" / "raw"
    raw_dir.mkdir(parents=True)
    _prepare_polyglot_raw(raw_dir)
    (raw_dir / "composer-audit-projects.tsv").unlink()
    out_dir = _run_builder(
        tmp_path,
        {
            "STATUS_NPM": "ok",
            "STATUS_COMPOSER": "skipped (no composer.lock in any of the 1 project(s))",
            "STATUS_HADOLINT": "not-applicable",
        },
    )
    scan, err = load_summary(out_dir)
    assert err is None and scan is not None
    tools = {t.id: t for t in scan.tools}
    assert tools["composer-audit"].status == "skipped"
    assert tools["composer-audit"].report is None
    assert not (out_dir / "composer-audit.md").exists()


# --------------------------------------------------------------------------------------
# TUI
# --------------------------------------------------------------------------------------


async def test_tui_lists_composer_report_in_selector(tmp_path: Path) -> None:
    from secdash.collect import collect_run
    from secdash.tui.app import SecDashApp

    home = tmp_path / "secdash_home"
    out_dir = tmp_path / "repos" / "php-app" / "analysis" / "main_20261209-080000"
    out_dir.mkdir(parents=True)
    (out_dir / "summary.md").write_text("# Summary\n", encoding="utf-8")
    (out_dir / "composer-audit.md").write_text("# composer audit\n", encoding="utf-8")
    payload = {
        "schema_version": 1,
        "generator": {"name": "security-scan.sh", "version": "1.3.0"},
        "repo": {"name": "php-app", "branch": "main", "commit": "cafebabe", "dirty": False},
        "scanned_at": "2026-12-09 08:00:00",
        "scanned_at_iso": "2026-12-09T08:00:00-0300",
        "tools": [
            {"id": "composer-audit", "label": "composer audit", "status": "ok", "report": "composer-audit.md", "total": 1},
        ],
        "totals": {
            "findings": 1,
            "raw_findings": 1,
            "deduplicated": 0,
            "by_severity": {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 0, "LOW": 0, "INFO": 0},
        },
        "findings": [
            {
                "id": "aaaabbbbccccdddd",
                "tool": "composer-audit",
                "scope": "worktree",
                "severity": "HIGH",
                "native_severity": "high",
                "rule": "CVE-2024-1111",
                "file": "api/composer.lock",
                "line": None,
                "title": "Command injection in http-kernel",
                "commit": None,
                "package": "symfony/http-kernel",
                "installed": "v5.4.0",
                "fixed": None,
                "detected_by": ["composer-audit"],
                "aliases": ["CVE-2024-1111", "PKSA-ABCD-EFGH-IJKL"],
            }
        ],
    }
    (out_dir / "summary.json").write_text(json.dumps(payload), encoding="utf-8")
    run_id = "20261209-080000"
    run_dir = home / "runs" / run_id
    run_dir.mkdir(parents=True)
    (run_dir / "run.tsv").write_text(
        "repo_id\tname\trel_path\thost_path\tstatus\texit_code\tduration_s\tout_dir\tlog\n"
        f"php-app\tphp-app\tphp-app\t{(tmp_path / 'repos' / 'php-app').as_posix()}\tok\t0\t5\t{out_dir.as_posix()}\t\n",
        encoding="utf-8",
    )
    collect_run(home, run_id, kind="full")
    (home / "latest").write_text(f"{run_id}\n", encoding="utf-8")
    (home / "latest-full").write_text(f"{run_id}\n", encoding="utf-8")

    app = SecDashApp(secdash_home=home)
    async with app.run_test(size=(145, 42)) as pilot:
        await pilot.pause()
        report_select = app.query_one("#report-select", Select)
        option_values = [opt[1] for opt in report_select._options]  # noqa: SLF001
        assert "composer-audit.md" in option_values


def test_tui_fallback_report_list_and_progress_label_mention_composer() -> None:
    root = find_project_root()
    app_src = (root / "dashboard" / "src" / "secdash" / "tui" / "app.py").read_text(encoding="utf-8")
    screens_src = (root / "dashboard" / "src" / "secdash" / "tui" / "screens.py").read_text(encoding="utf-8")
    assert "composer-audit.md" in app_src
    assert "composer audit (" in screens_src
