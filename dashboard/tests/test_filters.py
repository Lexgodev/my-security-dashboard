"""Pruebas unitarias de `secdash.filters` y utilidades de `secdash.actions`."""

from __future__ import annotations

from pathlib import Path

from secdash.actions import build_copy_reference, open_in_editor
from secdash.config import SecDashConfig
from secdash.filters import matches_finding, parse_filter
from secdash.models import Finding, TriageEntry


def _sample_finding(**overrides: object) -> Finding:
    base = {
        "id": "abcd1234ef567890",
        "tool": "semgrep",
        "scope": "worktree",
        "severity": "HIGH",
        "native_severity": "ERROR",
        "rule": "javascript.lang.security.audit.bypass-tls",
        "file": "src/http/client.js",
        "line": 26,
        "title": "TLS certificate verification disabled",
        "commit": None,
        "package": None,
        "installed": None,
        "fixed": None,
    }
    base.update(overrides)
    return Finding(**base)  # type: ignore[arg-type]


def test_severity_exact_and_threshold_matching() -> None:
    high_f = _sample_finding(severity="HIGH")
    low_f = _sample_finding(severity="LOW")

    q_ge_med = parse_filter("sev:>=medium")
    assert matches_finding(high_f, q_ge_med) is True
    assert matches_finding(low_f, q_ge_med) is False

    q_multi = parse_filter("sev:crit,low")
    assert matches_finding(high_f, q_multi) is False
    assert matches_finding(low_f, q_multi) is True


def test_combined_boolean_and_filters() -> None:
    f = _sample_finding()
    q_match = parse_filter("sev:>=high tool:semgrep is:new file:src/http certificate")
    assert matches_finding(f, q_match, repo_name="portal-api", is_new=True) is True
    assert matches_finding(f, q_match, repo_name="portal-api", is_new=False) is False

    q_wrong_tool = parse_filter("tool:gitleaks certificate")
    assert matches_finding(f, q_wrong_tool, is_new=True) is False


def test_triage_filters_and_requires_hidden() -> None:
    f = _sample_finding()
    fp_entry = TriageEntry(
        state="false_positive",
        note="Entorno mock de pruebas",
        date="2026-12-03",
        rule=f.rule,
        file=f.file,
    )
    q_fp = parse_filter("is:fp")
    assert q_fp.requires_hidden is True
    assert matches_finding(f, q_fp, triage=None) is False
    assert matches_finding(f, q_fp, triage=fp_entry) is True


def test_unclosed_quote_while_typing_is_safe() -> None:
    f = _sample_finding()
    q = parse_filter('sev:high "verification')
    assert matches_finding(f, q) is True


def test_deleted_history_file_returns_git_show_fallback(tmp_path: Path) -> None:
    repo_dir = tmp_path / "my repo"
    repo_dir.mkdir()
    hist_finding = _sample_finding(
        tool="gitleaks",
        scope="history",
        file="config/old-secret.env",
        line=9,
        commit="89ab01cd",
    )

    ref = build_copy_reference(repo_dir, hist_finding)
    assert "git -C" in ref
    assert "show 89ab01cd:config/old-secret.env" in ref

    cfg = SecDashConfig(home=tmp_path / "home")
    opened, msg, fallback = open_in_editor(repo_dir, hist_finding, cfg)
    assert opened is False
    assert fallback is not None
    assert "show 89ab01cd:config/old-secret.env" in fallback
    assert "portapapeles" in msg
