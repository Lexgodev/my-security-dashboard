"""Deduplicación determinista de vulnerabilidades de dependencias (CVEs / GHSAs) entre múltiples escáneres."""

from __future__ import annotations

import re
from collections import defaultdict
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field

from secdash import severity
from secdash.models import Finding

SCA_TOOLS: frozenset[str] = frozenset({"trivy", "osv-scanner", "composer-audit", "npm-audit"})
_TOOL_PRIORITY: dict[str, int] = {
    "trivy": 0,
    "osv-scanner": 1,
    "composer-audit": 2,
    "npm-audit": 3,
}

_ADV_RE = re.compile(
    r"\b(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d+|GO-\d{4}-\d+|PKSA-[a-z0-9]+(?:-[a-z0-9]+)+)\b",
    re.IGNORECASE,
)
_PYTHON_MANIFEST_RE = re.compile(
    r"(?:^|/)(?:requirements[^/]*\.txt|poetry\.lock|Pipfile\.lock|pdm\.lock|uv\.lock|pylock(?:\.[^/]+)?\.toml)$",
    re.IGNORECASE,
)


def normalize_advisory_id(raw: str) -> str:
    """Normaliza el formato canónico de un identificador CVE / GHSA / OSV."""
    clean = raw.strip()
    if clean.lower().startswith("ghsa-") and len(clean) > 5:
        return f"GHSA-{clean[5:].lower()}"
    return clean.upper()


def extract_advisory_aliases(*values: str | Iterable[str] | None) -> tuple[str, ...]:
    """Extrae todos los identificadores CVE/GHSA/PYSEC/RUSTSEC/GO presentes en texto o listas."""
    found: set[str] = set()
    for val in values:
        if val is None:
            continue
        if isinstance(val, str):
            for match in _ADV_RE.findall(val):
                found.add(normalize_advisory_id(match))
        else:
            for item in val:
                if item:
                    for match in _ADV_RE.findall(str(item)):
                        found.add(normalize_advisory_id(match))
    return tuple(sorted(found))


def _normalize_package_key(file_path: str, pkg_name: str) -> str:
    clean = pkg_name.strip().lower()
    if not clean:
        return ""
    if _PYTHON_MANIFEST_RE.search(file_path):
        return re.sub(r"[-_.]+", "-", clean)
    return clean


def _tool_prio(tool_name: str) -> int:
    return _TOOL_PRIORITY.get(tool_name.lower(), 99)


@dataclass(slots=True)
class _MergeGroup:
    members: list[Finding]
    min_idx: int
    aliases: set[str] = field(default_factory=set)


def _merge_members(members: list[Finding]) -> Finding:
    ordered = sorted(members, key=lambda f: (_tool_prio(f.tool), f.id))
    primary = ordered[0]

    best_sev = severity.worst(m.severity for m in ordered) or primary.severity

    alias_pool: set[str] = set()
    for m in ordered:
        alias_pool.update(extract_advisory_aliases(m.rule, m.aliases, m.title))
    sorted_aliases = tuple(sorted(alias_pool))

    cve_alias = next((a for a in sorted_aliases if a.startswith("CVE-")), None)
    best_rule = primary.rule if primary.rule.upper().startswith("CVE-") else (cve_alias or primary.rule)

    seen_tools: list[str] = []
    for m in ordered:
        for t in m.all_tools:
            if t and t not in seen_tools:
                seen_tools.append(t)
    seen_tools.sort(key=lambda t: (_tool_prio(t), t))

    best_title = next(
        (m.title for m in ordered if m.title and not m.title.lower().startswith("via ")),
        primary.title,
    )
    best_installed = primary.installed or next((m.installed for m in ordered if m.installed), None)
    best_fixed = primary.fixed or next((m.fixed for m in ordered if m.fixed), None)

    return Finding(
        id=primary.id,
        tool=primary.tool,
        scope=primary.scope,
        severity=best_sev,
        native_severity=primary.native_severity,
        rule=best_rule,
        file=primary.file,
        line=primary.line,
        title=best_title,
        commit=primary.commit,
        package=primary.package,
        installed=best_installed,
        fixed=best_fixed,
        detected_by=tuple(seen_tools),
        aliases=sorted_aliases,
    )


def deduplicate_findings(findings: Sequence[Finding]) -> tuple[list[Finding], int]:
    """Fusiona hallazgos de vulnerabilidades de dependencias que refieren al mismo paquete y CVE/GHSA.

    Conserva el `id` y `tool` primario según prioridad (`trivy` -> `osv-scanner` -> `composer-audit` -> `npm-audit`)
    para mantener compatibilidad con el historial de corridas y con `triage.json`.
    Devuelve `(hallazgos_deduplicados, cantidad_fusionada)`.
    """
    if not findings:
        return [], 0

    buckets: dict[tuple[str, str], list[tuple[int, Finding]]] = defaultdict(list)
    passthrough: list[tuple[int, Finding]] = []

    for idx, f in enumerate(findings):
        if f.package and f.tool.lower() in SCA_TOOLS:
            norm_file = f.file.replace("\\", "/").removeprefix("/src/").removeprefix("./").lower()
            norm_pkg = _normalize_package_key(norm_file, f.package)
            buckets[(norm_file, norm_pkg)].append((idx, f))
        else:
            passthrough.append((idx, f))

    merged_with_pos: list[tuple[int, Finding]] = list(passthrough)

    for entries in buckets.values():
        precise = [(idx, f) for idx, f in entries if f.tool.lower() != "npm-audit"]
        npm_entries = [(idx, f) for idx, f in entries if f.tool.lower() == "npm-audit"]
        groups: list[_MergeGroup] = []

        for idx, f in precise:
            f_aliases = set(extract_advisory_aliases(f.rule, f.aliases, f.title))
            matching_indices = [
                g_idx
                for g_idx, g in enumerate(groups)
                if (f_aliases and (g.aliases & f_aliases))
                or (not f_aliases and any(m.rule.lower() == f.rule.lower() for m in g.members))
            ]
            if not matching_indices:
                groups.append(_MergeGroup(members=[f], min_idx=idx, aliases=set(f_aliases)))
            else:
                target = groups[matching_indices[0]]
                target.members.append(f)
                target.min_idx = min(target.min_idx, idx)
                target.aliases.update(f_aliases)
                for other_idx in reversed(matching_indices[1:]):
                    other = groups.pop(other_idx)
                    target.members.extend(other.members)
                    target.min_idx = min(target.min_idx, other.min_idx)
                    target.aliases.update(other.aliases)

        for idx, npm_f in npm_entries:
            npm_aliases = set(extract_advisory_aliases(npm_f.rule, npm_f.aliases, npm_f.title))
            if npm_aliases and groups:
                covered: set[str] = set()
                for g in groups:
                    overlap = g.aliases & npm_aliases
                    if overlap:
                        g.members.append(npm_f)
                        g.min_idx = min(g.min_idx, idx)
                        covered.update(overlap)
                if covered == npm_aliases:
                    continue
            groups.append(_MergeGroup(members=[npm_f], min_idx=idx, aliases=set(npm_aliases)))

        for g in groups:
            merged_with_pos.append((g.min_idx, _merge_members(g.members)))

    merged_with_pos.sort(key=lambda item: item[0])
    deduped = [item[1] for item in merged_with_pos]
    merged_count = max(0, len(findings) - len(deduped))
    return deduped, merged_count
