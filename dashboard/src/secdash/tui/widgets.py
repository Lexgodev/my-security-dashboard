"""Widgets reutilizables y constructores visuales Rich para tarjetas KPI, banners y celdas de tabla."""

from __future__ import annotations

from rich.text import Text
from textual.events import Click
from textual.message import Message
from textual.widgets import Static

from secdash import severity
from secdash.models import Finding, RepoState, SeverityLevel, TriageEntry
from secdash.toolcheck import ToolCheckReport, ToolCheckStatus


class KpiCard(Static):
    """Tarjeta superior de métricas globales con soporte para estados visuales (.card.-alert / .-warn / .-ok)."""

    def set_tone(self, tone: str | None) -> None:
        """Actualiza la clase semántica de borde/acento ('ok', 'warn', 'alert' o None)."""
        for cls in ("-ok", "-warn", "-alert"):
            self.remove_class(cls)
        if tone in ("ok", "warn", "alert"):
            self.add_class(f"-{tone}")


class ToolStatusBar(Static):
    """Barra de estado inferior que muestra la comprobación de actualizaciones de herramientas al abrir la app."""

    class Clicked(Message):
        """Evento emitido al hacer clic sobre la barra de estado de herramientas."""

    def on_click(self, event: Click) -> None:
        event.stop()
        self.post_message(self.Clicked())

    def _set_tone(self, tone: str | None) -> None:
        for cls in ("-checking", "-ok", "-warn", "-info"):
            self.remove_class(cls)
        if tone in ("checking", "ok", "warn", "info"):
            self.add_class(f"-{tone}")

    def set_checking(self, step: int = 0, total: int = 0, current_label: str = "") -> None:
        """Muestra el estado de progreso mientras se verifican contenedores y herramientas."""
        self._set_tone("checking")
        txt = Text()
        txt.append(" ⟳ Chequeando actualizaciones de herramientas… ", style="bold #0b0e14 on #4cc9f0")
        if total > 0:
            bar_width = 12
            filled = max(1, min(bar_width, round((step / total) * bar_width))) if step > 0 else 0
            txt.append("  ")
            txt.append("━" * filled, style="bold #00f5d4")
            txt.append("─" * (bar_width - filled), style="dim #4a5568")
            txt.append(f" {step}/{total}", style="bold #4cc9f0")
            if current_label:
                txt.append(f" · {current_label}", style="dim #e2e8f0")
        self.update(txt)

    def set_report(self, report: ToolCheckReport) -> None:
        """Renderiza el resultado final de la verificación de herramientas."""
        headline, tone = report.summary_headline()
        self._set_tone(tone)
        txt = Text()
        if tone == "warn":
            txt.append(" HERRAMIENTAS ", style="bold #0b0e14 on #ffb703")
            txt.append(f"  {headline}", style="bold #ffb703")
            txt.append("  ·  [u] Ver detalle / Actualizar", style="bold #4cc9f0")
        elif tone == "info":
            txt.append(" HERRAMIENTAS ", style="bold #0b0e14 on #4cc9f0")
            txt.append(f"  {headline}", style="#e2e8f0")
            txt.append("  ·  [u] Ver versiones", style="dim #4cc9f0")
        else:
            txt.append(" HERRAMIENTAS ", style="bold #0b0e14 on #06d6a0")
            txt.append(f"  {headline}", style="#06d6a0")
            txt.append("  ·  [u] Ver versiones", style="dim #94a3b8")
        self.update(txt)

    def set_disabled(self) -> None:
        """Muestra aviso discreto cuando CHECK_TOOL_UPDATES=no."""
        self._set_tone("info")
        txt = Text()
        txt.append(" HERRAMIENTAS ", style="bold #e2e8f0 on #292e42")
        txt.append("  Verificación automática desactivada (CHECK_TOOL_UPDATES=no)", style="dim")
        txt.append("  ·  [u] Comprobar manualmente", style="#4cc9f0")
        self.update(txt)


def format_tool_status_badge(status: ToolCheckStatus) -> Text:
    """Devuelve una celda Rich estilizada para el estado de versión de una herramienta."""
    mapping: dict[ToolCheckStatus, tuple[str, str]] = {
        "up_to_date": ("✔ Al día", "bold #06d6a0"),
        "update_available": ("⬆ Actualizar", "bold #ffb703"),
        "upstream_ahead": ("ℹ Tag al día*", "bold #4cc9f0"),
        "not_pulled": ("⬇ Sin descargar", "bold #ff9f1c"),
        "missing": ("✖ Falta", "bold #ef476f"),
        "offline": ("○ Sin red", "dim #94a3b8"),
        "docker_unavailable": ("⚠ Sin Docker", "bold #ef476f"),
    }
    label, style = mapping.get(status, (status, "dim"))
    return Text(label, style=style)


def build_severity_bar(counts: dict[SeverityLevel, int], width: int = 16) -> Text:
    """Construye una barra proporcional Unicode coloreada por severidad (ej. ████▒▒░░)."""
    total = sum(counts.values())
    bar = Text()
    if total <= 0:
        bar.append("━" * width, style="bold #06d6a0")
        return bar

    bar_colors: dict[SeverityLevel, str] = {
        "CRITICAL": "#ff0054",
        "HIGH": "#ff5d8f",
        "MEDIUM": "#ffb703",
        "LOW": "#4cc9f0",
        "INFO": "#8d99ae",
    }
    allocated = 0
    non_zero = [lvl for lvl in severity.ORDER if counts.get(lvl, 0) > 0]
    for idx, sev in enumerate(non_zero):
        count = counts[sev]
        is_last = idx == len(non_zero) - 1
        seg = (width - allocated) if is_last else max(1, round((count / total) * width))
        seg = max(0, min(seg, width - allocated))
        if seg > 0:
            bar.append("█" * seg, style=bar_colors[sev])
            allocated += seg
    if allocated < width:
        bar.append("░" * (width - allocated), style="dim #4a5568")
    return bar


def format_severity_cell(sev: SeverityLevel) -> Text:
    """Formatea una etiqueta compacta de severidad con estilo Rich de alto contraste."""
    return Text(f" {severity.BADGE[sev]} ", style=severity.STYLE[sev])


def format_finding_status_cell(
    finding: Finding,
    *,
    is_new: bool,
    triage: TriageEntry | None,
) -> Text:
    """Construye el indicador de estado de un hallazgo (NUEVO, FP, ACEPTADO o HIST)."""
    out = Text()
    if triage is not None:
        if triage.state == "false_positive":
            out.append("FP", style="bold #4cc9f0")
        else:
            out.append("ACEPT.", style="bold #ffb703")
        return out

    if is_new:
        out.append("★ NUEVO", style="bold #ff5d8f")
        if finding.scope == "history":
            out.append(" · HIST", style="dim #c77dff")
        return out

    if finding.scope == "history":
        out.append("HIST", style="#c77dff")
    else:
        out.append("activo", style="dim")
    return out


def build_repo_banner_text(rs: RepoState, *, show_hidden: bool, only_new: bool) -> Text:
    """Construye el encabezado contextual del repositorio seleccionado (rama, commit y herramientas)."""
    entry = rs.entry
    text = Text()
    text.append(f" {entry.name} ", style="bold #0b0e14 on #4cc9f0")
    text.append("  ")

    if entry.branch:
        branch_style = "bold #ffb703" if entry.branch_changed else "bold #e2e8f0"
        prefix = "⚠ " if entry.branch_changed else "⎇ "
        text.append(f"{prefix}{entry.branch}", style=branch_style)
        if entry.commit:
            text.append(f" @ {entry.commit}", style="dim #94a3b8")
        if entry.dirty:
            text.append(" · sin commitear", style="italic #ffb703")
        else:
            text.append(" · árbol limpio", style="dim #06d6a0")
    else:
        text.append(f"Estado: {entry.status.upper()}", style="bold #ef476f")

    if entry.duration_s:
        text.append(f" · {entry.duration_s}s", style="dim")

    if only_new:
        text.append("  [VISTA: SOLO NUEVOS]", style="bold #ff5d8f")
    if show_hidden:
        text.append("  [TRIAGE VISIBLE]", style="bold #4cc9f0")

    text.append("\n")

    if rs.scan and rs.scan.tools:
        for idx, tool in enumerate(rs.scan.tools):
            if idx > 0:
                text.append("  ")
            st_lower = tool.status.lower()
            if st_lower.startswith("failed"):
                text.append(f"✖ {tool.label}: falló", style="bold #ef476f")
            elif st_lower.startswith("skipped"):
                text.append(f"○ {tool.label}: omitido", style="dim")
            elif tool.total == 0:
                text.append(f"● {tool.label}: 0", style="bold #06d6a0")
            else:
                text.append(f"▲ {tool.label}: {tool.total}", style="bold #ffb703")
        if rs.scan.deduplicated_count > 0:
            text.append(
                f"  · -{rs.scan.deduplicated_count} CVE dup. fusionados",
                style="dim #4cc9f0",
            )
    elif rs.hidden_findings:
        text.append(f"Ocultos por triage: {len(rs.hidden_findings)}", style="dim #94a3b8")
    else:
        text.append(f"Ruta: {entry.path}", style="dim #94a3b8")

    return text


def build_finding_detail_text(
    rs: RepoState,
    finding: Finding | None,
    *,
    run_log_tail: str = "",
) -> Text:
    """Construye la ficha enriquecida de la pestaña Detalle más los hallazgos corregidos del repo."""
    out = Text()
    entry = rs.entry

    if finding is not None:
        is_new = finding.id in set(entry.new_ids)
        triage = rs.triage_by_id.get(finding.id)

        out.append("FICHA DEL HALLAZGO\n", style="bold #4cc9f0")
        out.append("Severidad:  ", style="dim")
        out.append(f" {finding.severity} ", style=severity.STYLE[finding.severity])
        if finding.native_severity and finding.native_severity.upper() != finding.severity:
            out.append(f"  (nativa: {finding.native_severity})", style="dim")
        if is_new:
            out.append("   ★ NUEVO DESDE EL ESCANEO ANTERIOR", style="bold #ff5d8f")
        out.append("\n")

        other_tools = [t for t in finding.all_tools if t != finding.tool]
        out.append("Herramienta:", style="dim")
        if other_tools:
            out.append(f" {finding.tool} ", style="bold")
            out.append(f"(corroborado por: {', '.join(other_tools)})   ", style="#4cc9f0")
        else:
            out.append(f" {finding.tool}   ", style="bold")
        out.append("Ámbito:", style="dim")
        out.append(f" {finding.scope}   ", style="bold #c77dff" if finding.scope == "history" else "bold")
        out.append("ID estable:", style="dim")
        out.append(f" {finding.id}\n", style="#94a3b8")

        out.append("Regla / ID: ", style="dim")
        out.append(f"{finding.rule}\n", style="bold #e2e8f0")
        extra_aliases = [a for a in finding.aliases if a.upper() != finding.rule.upper()]
        if extra_aliases:
            out.append("Alias / IDs:", style="dim")
            out.append(f" {', '.join(extra_aliases)}\n", style="#4cc9f0")

        loc = f"{finding.file}:{finding.line}" if finding.line else (finding.file or "—")
        out.append("Ubicación:  ", style="dim")
        out.append(f"{loc}\n", style="bold #4cc9f0")

        if finding.commit:
            out.append("Commit Git: ", style="dim")
            out.append(f"{finding.commit}", style="bold #ffb703")
            out.append(f'   (git -C "{entry.path}" show {finding.commit}:{finding.file})\n', style="dim")

        if finding.package:
            out.append("Paquete:    ", style="dim")
            out.append(f"{finding.package}", style="bold")
            if finding.installed:
                out.append(f"  · instalado: {finding.installed}", style="#ffb703")
            if finding.fixed:
                out.append(f"  · corregido en: {finding.fixed}", style="bold #06d6a0")
            else:
                out.append("  · sin parche automático reportado", style="dim")
            out.append("\n")

        if triage is not None:
            label = "FALSO POSITIVO" if triage.state == "false_positive" else "RIESGO ACEPTADO"
            out.append("\nTriage:     ", style="dim")
            out.append(f"[{label}] ", style="bold #4cc9f0")
            out.append(f"({triage.date}) — {triage.note or 'Sin nota'}\n", style="italic")

        out.append("\nDescripción:\n", style="dim")
        out.append(f"{finding.title or '(Sin descripción adicional)'}\n", style="#e2e8f0")
        out.append(
            "\nAtajos: [o] Abrir en VS Code · [c] Copiar ruta/comando · [f] Marcar Triage\n",
            style="dim #94a3b8",
        )
    else:
        if entry.status in ("failed", "timeout", "incompatible_schema"):
            out.append(f"✖ El repositorio terminó con estado: {entry.status.upper()}\n\n", style="bold #ef476f")
            if entry.status == "incompatible_schema":
                out.append(
                    "El archivo summary.json tiene una versión de esquema desconocida. "
                    "Actualiza SecDash o vuelve a ejecutar el escáner.\n",
                    style="#ffb703",
                )
            elif run_log_tail:
                out.append("Últimas líneas del log de ejecución:\n", style="bold #4cc9f0")
                out.append(run_log_tail + "\n", style="dim")
        elif entry.status == "skipped":
            out.append("○ Repositorio excluido mediante ~/.secdash/scanignore.\n", style="dim")
        else:
            out.append("✔ Sin hallazgos seleccionados o repositorio limpio.\n", style="bold #06d6a0")

    if entry.fixed:
        out.append("\n" + "─" * 64 + "\n", style="dim")
        out.append(
            f"✔ CORREGIDOS DESDE EL ESCANEO ANTERIOR ({len(entry.fixed)})\n",
            style="bold #06d6a0",
        )
        for b in entry.fixed[:25]:
            out.append(f"  • [{b.severity}] {b.tool} · {b.rule} ", style="#06d6a0")
            out.append(f"({b.file})\n", style="dim")
        if len(entry.fixed) > 25:
            out.append(f"  … y {len(entry.fixed) - 25} más.\n", style="dim")

    return out
