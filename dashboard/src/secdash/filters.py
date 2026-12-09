"""Parser declarativo de consultas para filtrar hallazgos en la TUI sin efectos secundarios."""

from __future__ import annotations

import shlex
from dataclasses import dataclass, field

from secdash import severity
from secdash.models import Finding, SeverityLevel, TriageEntry

_SEV_ALIASES: dict[str, SeverityLevel] = {
    "CRIT": "CRITICAL",
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MED": "MEDIUM",
    "MEDIUM": "MEDIUM",
    "MODERATE": "MEDIUM",
    "LOW": "LOW",
    "INFO": "INFO",
}


@dataclass(slots=True)
class FilterQuery:
    """Representación estructurada de una búsqueda (ej. `sev:>=high tool:semgrep is:new auth`)."""

    severities: set[SeverityLevel] | None = None
    tools: set[str] = field(default_factory=set)
    repos: set[str] = field(default_factory=set)
    scopes: set[str] = field(default_factory=set)
    rules: list[str] = field(default_factory=list)
    file_substrings: list[str] = field(default_factory=list)
    only_new: bool = False
    only_fp: bool = False
    only_accepted: bool = False
    only_triaged: bool = False
    free_terms: list[str] = field(default_factory=list)

    @property
    def requires_hidden(self) -> bool:
        """Indica si la consulta pide explícitamente ver hallazgos marcados en triage."""
        return self.only_fp or self.only_accepted or self.only_triaged


def _resolve_sev_token(raw: str) -> set[SeverityLevel] | None:
    expr = raw.strip().upper()
    if not expr:
        return None

    if expr.startswith(">="):
        target = _SEV_ALIASES.get(expr[2:].strip())
        if target is None:
            return set()
        threshold = severity.rank(target)
        return {lvl for lvl in severity.ORDER if severity.rank(lvl) <= threshold}

    if expr.startswith("<="):
        target = _SEV_ALIASES.get(expr[2:].strip())
        if target is None:
            return set()
        threshold = severity.rank(target)
        return {lvl for lvl in severity.ORDER if severity.rank(lvl) >= threshold}

    matched: set[SeverityLevel] = set()
    for part in expr.split(","):
        mapped = _SEV_ALIASES.get(part.strip())
        if mapped is not None:
            matched.add(mapped)
    return matched


def parse_filter(query_text: str) -> FilterQuery:
    """Convierte el texto escrito en la barra '/' en un FilterQuery estructurado."""
    text = query_text.strip()
    if not text:
        return FilterQuery()

    try:
        tokens = shlex.split(text, posix=True)
    except ValueError:
        # Si el usuario aún no cerró unas comillas mientras escribe, dividir por espacios sin fallar
        tokens = text.replace('"', "").replace("'", "").split()

    query = FilterQuery()
    for token in tokens:
        if ":" in token and not token.startswith(":"):
            prefix, val = token.split(":", 1)
            key = prefix.lower()
            val_clean = val.strip()
            if not val_clean:
                continue

            if key == "sev":
                resolved = _resolve_sev_token(val_clean)
                if resolved is not None:
                    query.severities = resolved if query.severities is None else (query.severities & resolved)
                continue

            if key == "tool":
                for item in val_clean.lower().split(","):
                    if item.strip():
                        query.tools.add(item.strip())
                continue

            if key == "repo":
                for item in val_clean.lower().split(","):
                    if item.strip():
                        query.repos.add(item.strip())
                continue

            if key == "scope":
                for item in val_clean.lower().split(","):
                    if item.strip():
                        query.scopes.add(item.strip())
                continue

            if key == "file":
                query.file_substrings.append(val_clean.replace("\\", "/").lower())
                continue

            if key == "rule":
                query.rules.append(val_clean.lower())
                continue

            if key == "is":
                flag = val_clean.lower()
                if flag == "new":
                    query.only_new = True
                elif flag in ("fp", "false_positive", "false-positive"):
                    query.only_fp = True
                elif flag == "accepted":
                    query.only_accepted = True
                elif flag in ("triaged", "hidden"):
                    query.only_triaged = True
                continue

        query.free_terms.append(token.lower())

    return query


def matches_finding(
    finding: Finding,
    query: FilterQuery,
    *,
    repo_name: str = "",
    repo_id: str = "",
    is_new: bool = False,
    triage: TriageEntry | None = None,
) -> bool:
    """Evalúa si un hallazgo cumple todas las condiciones (AND) del filtro activo."""
    if query.severities is not None and finding.severity not in query.severities:
        return False

    if query.tools:
        candidate_tools = [tl.lower() for tl in finding.all_tools]
        if not any(
            t == cand or cand.startswith(t)
            for t in query.tools
            for cand in candidate_tools
        ):
            return False

    if query.repos:
        r_name = repo_name.lower()
        r_id = repo_id.lower()
        if not any(r in r_name or r in r_id for r in query.repos):
            return False

    if query.scopes and finding.scope.lower() not in query.scopes:
        return False

    norm_file = finding.file.replace("\\", "/").lower()
    for sub in query.file_substrings:
        if sub not in norm_file:
            return False

    rule_lower = finding.rule.lower()
    rule_candidates = [rule_lower, *(a.lower() for a in finding.aliases)]
    for r_sub in query.rules:
        if not any(r_sub in cand for cand in rule_candidates):
            return False

    if query.only_new and not is_new:
        return False

    if query.only_fp and (triage is None or triage.state != "false_positive"):
        return False

    if query.only_accepted and (triage is None or triage.state != "accepted"):
        return False

    if query.only_triaged and triage is None:
        return False

    if query.free_terms:
        haystack = " ".join(
            [
                rule_lower,
                *(a.lower() for a in finding.aliases),
                *(t.lower() for t in finding.all_tools),
                norm_file,
                finding.title.lower(),
                (finding.package or "").lower(),
                repo_name.lower(),
            ]
        )
        for term in query.free_terms:
            if term not in haystack:
                return False

    return True
