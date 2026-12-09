"""Contratos de datos tipados compartidos entre summary.json, run.tsv, index.json, triage.json y la TUI."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
FindingScope = Literal["worktree", "history"]
RunKind = Literal["full", "partial"]
RepoRunStatus = Literal["ok", "partial", "failed", "timeout", "skipped", "incompatible_schema"]
TriageState = Literal["false_positive", "accepted"]


@dataclass(frozen=True, slots=True)
class Finding:
    """Hallazgo individual proveniente de <repo>/analysis/<rama>_<ts>/summary.json."""

    id: str
    tool: str
    scope: FindingScope
    severity: SeverityLevel
    native_severity: str
    rule: str
    file: str
    line: int | None = None
    title: str = ""
    commit: str | None = None
    package: str | None = None
    installed: str | None = None
    fixed: str | None = None
    detected_by: tuple[str, ...] = ()
    aliases: tuple[str, ...] = ()

    @property
    def all_tools(self) -> tuple[str, ...]:
        """Devuelve todas las herramientas que detectaron o corroboraron este hallazgo."""
        if self.detected_by:
            return self.detected_by
        return (self.tool,)


@dataclass(frozen=True, slots=True)
class FindingBrief:
    """Resumen compacto almacenado en index.json para calcular diffs aunque analysis/ se limpie."""

    id: str
    tool: str
    severity: SeverityLevel
    rule: str
    file: str


@dataclass(frozen=True, slots=True)
class ToolSummary:
    """Estado de ejecución y conteo de una herramienta dentro de summary.json."""

    id: str
    label: str
    status: str
    report: str | None
    total: int | None


@dataclass(frozen=True, slots=True)
class RepoScan:
    """Representación validada de un archivo summary.json (schema_version == 1)."""

    schema_version: int
    repo_name: str
    branch: str
    commit: str
    dirty: bool
    scanned_at: str
    scanned_at_iso: str
    tools: tuple[ToolSummary, ...]
    total_findings: int
    by_severity: dict[SeverityLevel, int]
    findings: tuple[Finding, ...]
    deduplicated_count: int = 0


@dataclass(frozen=True, slots=True)
class RunTsvRow:
    """Fila producida por bin/run-all.sh dentro de ~/.secdash/runs/<run_id>/run.tsv."""

    repo_id: str
    name: str
    rel_path: str
    host_path: str
    status: str
    exit_code: int
    duration_s: int
    out_dir: str
    log: str


@dataclass(frozen=True, slots=True)
class TriageEntry:
    """Decisión de triage persistida en ~/.secdash/triage.json bajo la clave '<repo_id>:<finding_id>'."""

    state: TriageState
    note: str
    date: str
    rule: str
    file: str


@dataclass(slots=True)
class RepoIndexEntry:
    """Entrada de un repositorio dentro de ~/.secdash/runs/<run_id>/index.json."""

    repo_id: str
    name: str
    path: str
    status: RepoRunStatus
    exit_code: int
    duration_s: int
    out_dir: str
    log: str = ""
    branch: str | None = None
    commit: str | None = None
    dirty: bool = False
    total_findings: int = 0
    by_severity: dict[SeverityLevel, int] = field(default_factory=dict)
    first_scan: bool = False
    prev_run_id: str | None = None
    branch_changed: bool = False
    new_ids: list[str] = field(default_factory=list)
    fixed: list[FindingBrief] = field(default_factory=list)
    findings_brief: list[FindingBrief] = field(default_factory=list)


@dataclass(slots=True)
class RunTotals:
    """Totales agregados de una corrida en index.json."""

    repos: int = 0
    scanned: int = 0
    with_findings: int = 0
    failed: int = 0
    findings: int = 0
    new: int = 0
    fixed: int = 0


@dataclass(slots=True)
class RunIndex:
    """Índice central de una ejecución (~/.secdash/runs/<run_id>/index.json)."""

    schema_version: int
    run_id: str
    kind: RunKind
    started_at: str
    finished_at: str
    totals: RunTotals
    repos: list[RepoIndexEntry] = field(default_factory=list)


@dataclass(slots=True)
class RepoState:
    """Estado consolidado de un repositorio para la TUI (último full + partial más reciente + triage)."""

    entry: RepoIndexEntry
    scan: RepoScan | None = None
    visible_findings: list[Finding] = field(default_factory=list)
    hidden_findings: list[Finding] = field(default_factory=list)
    triage_by_id: dict[str, TriageEntry] = field(default_factory=dict)
