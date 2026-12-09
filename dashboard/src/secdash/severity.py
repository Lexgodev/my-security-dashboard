"""Escala normalizada de severidades, iconos y paleta de estilos Rich (fuente única de verdad)."""

from __future__ import annotations

from collections.abc import Iterable

from secdash.models import SeverityLevel

ORDER: tuple[SeverityLevel, ...] = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")

NATIVE_TO_NORMALIZED: dict[str, SeverityLevel] = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "ERROR": "HIGH",
    "SECRET": "HIGH",
    "MEDIUM": "MEDIUM",
    "MODERATE": "MEDIUM",
    "WARNING": "MEDIUM",
    "LOW": "LOW",
    "INFO": "INFO",
    "STYLE": "INFO",
    "UNKNOWN": "INFO",
}

# Paleta SecOps Neon / Tokyo Night de alto contraste para Rich y DataTables
STYLE: dict[SeverityLevel, str] = {
    "CRITICAL": "bold #ffffff on #d90429",
    "HIGH": "bold #ff5d8f",
    "MEDIUM": "bold #ffb703",
    "LOW": "#4cc9f0",
    "INFO": "dim #8d99ae",
}

BADGE: dict[SeverityLevel, str] = {
    "CRITICAL": "CRIT",
    "HIGH": "HIGH",
    "MEDIUM": "MED ",
    "LOW": "LOW ",
    "INFO": "INFO",
}

REPO_STATUS_STYLE: dict[str, tuple[str, str]] = {
    "ok_clean": ("●", "bold #06d6a0"),
    "ok_findings": ("▲", "bold #ffb703"),
    "partial": ("◐", "bold #f77f00"),
    "failed": ("✖", "bold #ef476f"),
    "timeout": ("⏱", "bold #c77dff"),
    "skipped": ("○", "dim #6c757d"),
    "incompatible_schema": ("⚠", "bold #ff9f1c"),
}


def normalize(raw_severity: str | None) -> SeverityLevel:
    """Convierte la severidad nativa de cualquier herramienta a la escala unificada."""
    if not raw_severity:
        return "INFO"
    return NATIVE_TO_NORMALIZED.get(raw_severity.strip().upper(), "INFO")


def rank(severity: str) -> int:
    """Devuelve el índice de prioridad (0 = más crítico)."""
    try:
        return ORDER.index(severity.upper())  # type: ignore[arg-type]
    except ValueError:
        return len(ORDER)


def worst(severities: Iterable[SeverityLevel]) -> SeverityLevel | None:
    """Devuelve la severidad más alta presente en una colección o None si está vacía."""
    items = list(severities)
    if not items:
        return None
    return min(items, key=rank)
