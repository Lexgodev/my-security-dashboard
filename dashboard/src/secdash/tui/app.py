"""Aplicación principal SecDashApp (Textual): layout de paneles, pestañas, filtros, triage y temas."""

from __future__ import annotations

from datetime import date
from pathlib import Path

from rich.text import Text
from textual import work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.theme import Theme
from textual.widgets import (
    DataTable,
    Footer,
    Header,
    Input,
    MarkdownViewer,
    Select,
    Sparkline,
    Static,
    TabbedContent,
    TabPane,
)

from secdash import severity
from secdash.actions import build_copy_reference, open_in_editor
from secdash.config import SecDashConfig, get_secdash_home, load_config
from secdash.filters import FilterQuery, matches_finding, parse_filter
from secdash.models import Finding, RepoState, TriageEntry, TriageState
from secdash.state import DashboardSnapshot, load_current_state, load_run_history
from secdash.store import is_scan_locked, load_triage, read_pointer, save_triage
from secdash.toolcheck import ToolCheckReport, check_all_tools
from secdash.tui.screens import (
    DirectoryExplorerScreen,
    GlobalRulesScreen,
    HelpModal,
    LiveScanModal,
    ScanOptionsModal,
    ToolUpdatesModal,
    TriageModal,
)
from secdash.tui.widgets import (
    KpiCard,
    ToolStatusBar,
    build_finding_detail_text,
    build_repo_banner_text,
    build_severity_bar,
    format_finding_status_cell,
    format_severity_cell,
)

SECDASH_THEMES: tuple[Theme, ...] = (
    Theme(
        name="secops-neon",
        primary="#00f5d4",
        secondary="#4cc9f0",
        accent="#c77dff",
        warning="#ffb703",
        error="#ff4d6d",
        success="#06d6a0",
        foreground="#e2e8f0",
        background="#0b0e14",
        surface="#111622",
        panel="#171e2e",
        dark=True,
    ),
    Theme(
        name="tokyo-night-sec",
        primary="#7aa2f7",
        secondary="#bb9af7",
        accent="#7dcfff",
        warning="#e0af68",
        error="#f7768e",
        success="#9ece6a",
        foreground="#c0caf5",
        background="#1a1b26",
        surface="#24283b",
        panel="#292e42",
        dark=True,
    ),
    Theme(
        name="phosphor-amber",
        primary="#ffb000",
        secondary="#ffd166",
        accent="#06d6a0",
        warning="#ff9f1c",
        error="#ef476f",
        success="#06d6a0",
        foreground="#ffe8b3",
        background="#0d0b07",
        surface="#17130b",
        panel="#211b10",
        dark=True,
    ),
)

THEME_CYCLE: tuple[str, ...] = tuple(t.name for t in SECDASH_THEMES)


class SecDashApp(App[None]):
    """Dashboard TUI estilo terminal SecOps para explorar escaneos diarios de seguridad."""

    CSS_PATH = "app.tcss"
    TITLE = "SecDash"
    SUB_TITLE = "Security Posture & Daily Scan Monitor"

    BINDINGS = [
        Binding("q", "quit", "Salir"),
        Binding("d", "open_directory_explorer", "Directorios"),
        Binding("slash", "focus_filter", "Filtrar", key_display="/"),
        Binding("escape", "clear_or_unfocus_filter", "Limpiar filtro", show=False),
        Binding("n", "toggle_new", "Nuevos"),
        Binding("h", "toggle_hidden", "Ocultos"),
        Binding("g", "global_view", "Global"),
        Binding("o", "open_editor", "Abrir"),
        Binding("c", "copy_ref", "Copiar"),
        Binding("f", "triage", "Triage"),
        Binding("r", "rescan_repo", "Re-escanear"),
        Binding("u", "show_tool_updates", "Herramientas"),
        Binding("t", "cycle_theme_mode", "Tema"),
        Binding("R", "reload_state", "Recargar", show=False),
        Binding("question_mark", "show_help", "Ayuda", key_display="?"),
    ]

    def __init__(
        self,
        secdash_home: Path | None = None,
        *,
        check_updates_on_startup: bool | None = None,
    ) -> None:
        super().__init__()
        self.secdash_home: Path = secdash_home if secdash_home is not None else get_secdash_home()
        self.cfg: SecDashConfig = load_config(self.secdash_home)
        self._check_updates_on_startup: bool = (
            self.cfg.check_tool_updates if check_updates_on_startup is None else check_updates_on_startup
        )
        self.tool_report: ToolCheckReport | None = None
        self.snapshot: DashboardSnapshot = DashboardSnapshot()
        self._repo_map: dict[str, RepoState] = {}
        self._finding_map: dict[str, Finding] = {}
        self.selected_repo_id: str | None = None
        self.selected_finding_id: str | None = None
        self.only_new: bool = False
        self.show_hidden: bool = False
        self.filter_text: str = ""
        self._last_seen_pointer: str | None = None
        self._suppress_report_event: bool = False
        self._last_explored_dir: Path | None = None
        self._last_selected_tools: list[str] | None = None

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Horizontal(
            KpiCard("REPOSITORIOS\n—", id="card-repos", classes="card"),
            KpiCard("POSTURA\n—", id="card-with", classes="card"),
            KpiCard("DISTRIBUCIÓN\n—", id="card-total", classes="card"),
            KpiCard("CAMBIOS HOY\n—", id="card-new", classes="card"),
            KpiCard("MOTOR ESCÁNER\n—", id="card-failed", classes="card"),
            id="cards",
        )
        with Horizontal(id="main"):
            yield DataTable(id="repos", cursor_type="row", zebra_stripes=True)
            with Vertical(id="right-pane"):
                yield Static("Cargando repositorios…", id="repo-banner")
                with TabbedContent(id="tabs"):
                    with TabPane("Hallazgos", id="tab-findings"):
                        yield Input(
                            placeholder="Filtrar: sev:>=high tool:semgrep is:new file:src/ texto… (Esc limpia)",
                            id="filter",
                        )
                        yield DataTable(id="findings", cursor_type="row", zebra_stripes=True)
                    with TabPane("Detalle", id="tab-detail"):
                        with VerticalScroll(id="detail-scroll"):
                            yield Static("", id="detail")
                    with TabPane("Reportes (.md)", id="tab-reports"):
                        yield Select[str](
                            [],
                            id="report-select",
                            prompt="Selecciona un reporte Markdown",
                            allow_blank=True,
                        )
                        yield MarkdownViewer("", show_table_of_contents=False, id="report")
                    with TabPane("Historial", id="tab-history"):
                        yield Static("Evolución del total de hallazgos en las últimas ejecuciones:", id="trend-label")
                        yield Sparkline([0.0], id="trend")
                        yield DataTable(id="history", cursor_type="row", zebra_stripes=True)
        yield ToolStatusBar("⟳ Chequeando actualizaciones de herramientas…", id="tool-status-bar")
        yield Footer()

    def on_mount(self) -> None:
        for custom_theme in SECDASH_THEMES:
            self.register_theme(custom_theme)
        desired_theme = self.cfg.tui_theme if self.cfg.tui_theme in THEME_CYCLE else THEME_CYCLE[0]
        self.theme = desired_theme

        repos_tbl = self.query_one("#repos", DataTable)
        repos_tbl.add_columns("", "Repositorio", "Tot", "Nuev")

        findings_tbl = self.query_one("#findings", DataTable)
        findings_tbl.add_columns("SEV", "Herr.", "Regla", "Archivo", "Lín", "Estado")

        history_tbl = self.query_one("#history", DataTable)
        history_tbl.add_columns("Corrida", "Tipo", "Repos", "Con Hallazgos", "Total", "Nuevos", "Corregidos", "Fallos")

        self.load_state()
        self.set_interval(30.0, self._check_external_updates)
        repos_tbl.focus()

        status_bar = self.query_one("#tool-status-bar", ToolStatusBar)
        if self._check_updates_on_startup:
            status_bar.set_checking(0, 0, "")
            self._start_tool_update_check()
        else:
            status_bar.set_disabled()

    @work(thread=True, exclusive=True, group="startup-toolcheck")
    def _start_tool_update_check(self) -> None:
        """Verifica en segundo plano las versiones de imágenes Docker y herramientas al abrir el dashboard."""

        def _on_progress(step: int, total: int, label: str) -> None:
            if not self.is_running:
                return
            try:
                self.call_from_thread(self._on_tool_check_progress, step, total, label)
            except Exception:
                return

        try:
            report = check_all_tools(self.cfg, on_progress=_on_progress, probe_containers=True)
        except Exception:
            return

        if not self.is_running:
            return
        try:
            self.call_from_thread(self._on_tool_check_finished, report)
        except Exception:
            return

    def _on_tool_check_progress(self, step: int, total: int, label: str) -> None:
        if not self.is_mounted:
            return
        self.query_one("#tool-status-bar", ToolStatusBar).set_checking(step, total, label)

    def _on_tool_check_finished(self, report: ToolCheckReport) -> None:
        self.tool_report = report
        if not self.is_mounted:
            return
        self.query_one("#tool-status-bar", ToolStatusBar).set_report(report)

    def on_tool_status_bar_clicked(self, _: ToolStatusBar.Clicked) -> None:
        self.action_show_tool_updates()

    def _check_external_updates(self) -> None:
        latest_now = read_pointer(self.secdash_home, "latest")
        locked_now = is_scan_locked(self.secdash_home)
        if latest_now != self._last_seen_pointer or locked_now != self.snapshot.scan_in_progress:
            self.load_state()

    def load_state(self, *, target_repo_id: str | None = None, target_finding_id: str | None = None) -> None:
        """Carga o recarga el estado consolidado desde ~/.secdash preservando la selección actual."""
        keep_repo = target_repo_id or self.selected_repo_id
        keep_finding = target_finding_id or self.selected_finding_id

        self.cfg = load_config(self.secdash_home)
        self.snapshot = load_current_state(self.secdash_home)
        self._last_seen_pointer = self.snapshot.latest_run_id
        self._repo_map = {rs.entry.repo_id: rs for rs in self.snapshot.repos}

        self._update_header_and_cards()
        self._populate_repos_table(keep_repo=keep_repo, keep_finding=keep_finding)
        self._populate_history_tab()

    def _update_header_and_cards(self) -> None:
        base = self.snapshot.base_run
        if base is None:
            self.sub_title = f"Sin ejecuciones registradas ({self.secdash_home})"
        else:
            kind_lbl = "completo" if base.kind == "full" else "parcial"
            extra = " · ⟳ escaneo en curso" if self.snapshot.scan_in_progress else ""
            self.sub_title = f"Corrida {base.run_id} ({kind_lbl}) · tema: {self.theme}{extra}"

        t = self.snapshot.totals
        skipped_count = sum(1 for rs in self.snapshot.repos if rs.entry.status == "skipped")

        # Tarjeta 1: Repositorios
        c_repos = self.query_one("#card-repos", KpiCard)
        r_txt = Text("REPOSITORIOS\n", style="dim")
        r_txt.append(f"{t.repos} total", style="bold")
        r_txt.append(f" · {t.scanned} ok", style="#4cc9f0")
        if skipped_count:
            r_txt.append(f" · {skipped_count} omit.", style="dim")
        c_repos.update(r_txt)
        c_repos.set_tone(None)

        # Tarjeta 2: Postura
        c_with = self.query_one("#card-with", KpiCard)
        clean_count = max(0, t.scanned - t.with_findings)
        w_txt = Text("POSTURA\n", style="dim")
        if t.scanned == 0 and base is None:
            w_txt.append("Pendiente de escaneo", style="dim")
            c_with.set_tone(None)
        elif t.with_findings == 0:
            w_txt.append(f"● {clean_count} limpios", style="bold #06d6a0")
            c_with.set_tone("ok")
        else:
            w_txt.append(f"▲ {t.with_findings} con hallazgos", style="bold #ffb703")
            w_txt.append(f" · {clean_count} ok", style="dim")
            c_with.set_tone("warn")
        c_with.update(w_txt)

        # Tarjeta 3: Severidad + Barra proporcional
        c_tot = self.query_one("#card-total", KpiCard)
        sev = self.snapshot.by_severity
        s_txt = Text()
        s_txt.append(
            f"{t.findings} ACTIVOS  C:{sev['CRITICAL']} H:{sev['HIGH']} M:{sev['MEDIUM']} L:{sev['LOW']}\n",
            style="bold",
        )
        s_txt.append_text(build_severity_bar(sev, width=22))
        c_tot.update(s_txt)
        c_tot.set_tone("alert" if (sev["CRITICAL"] > 0 or sev["HIGH"] > 0) else None)

        # Tarjeta 4: Cambios hoy
        c_new = self.query_one("#card-new", KpiCard)
        n_txt = Text("CAMBIOS HOY\n", style="dim")
        n_txt.append(f"+{t.new} nuevos", style="bold #ff5d8f" if t.new > 0 else "dim")
        n_txt.append("  ·  ", style="dim")
        n_txt.append(f"-{t.fixed} fijos", style="bold #06d6a0" if t.fixed > 0 else "dim")
        c_new.update(n_txt)
        c_new.set_tone("alert" if t.new > 0 else ("ok" if t.fixed > 0 else None))

        # Tarjeta 5: Motor escáner
        c_fail = self.query_one("#card-failed", KpiCard)
        f_txt = Text("MOTOR ESCÁNER\n", style="dim")
        if self.snapshot.scan_in_progress:
            f_txt.append("⟳ ESCANEO EN CURSO", style="bold #ffb703")
            c_fail.set_tone("warn")
        elif t.failed > 0:
            f_txt.append(f"✖ {t.failed} CON FALLO/TIMEOUT", style="bold #ef476f")
            c_fail.set_tone("alert")
        elif base is None:
            f_txt.append("Listo para iniciar", style="dim")
            c_fail.set_tone(None)
        else:
            f_txt.append("✔ OPERATIVO", style="bold #06d6a0")
            c_fail.set_tone("ok")
        c_fail.update(f_txt)

    def _populate_repos_table(self, *, keep_repo: str | None = None, keep_finding: str | None = None) -> None:
        repos_tbl = self.query_one("#repos", DataTable)
        repos_tbl.clear()

        if not self.snapshot.repos:
            self.selected_repo_id = None
            self.selected_finding_id = None
            self._show_empty_welcome()
            return

        selected_idx = 0
        for idx, rs in enumerate(self.snapshot.repos):
            entry = rs.entry
            if keep_repo and entry.repo_id == keep_repo:
                selected_idx = idx

            st = entry.status
            if st == "ok":
                icon_key = "ok_findings" if rs.visible_findings else "ok_clean"
            else:
                icon_key = st if st in severity.REPO_STATUS_STYLE else "failed"
            icon_char, icon_style = severity.REPO_STATUS_STYLE[icon_key]

            worst_sev = severity.worst(f.severity for f in rs.visible_findings)
            if st == "ok" and worst_sev in ("CRITICAL", "HIGH"):
                icon_style = severity.STYLE[worst_sev]

            name_cell = Text(entry.name[:24])
            if entry.branch_changed:
                name_cell.append(" ⚠", style="bold #ffb703")
            elif entry.dirty:
                name_cell.append(" *", style="dim #ffb703")

            if st in ("failed", "timeout", "skipped", "incompatible_schema"):
                label_map = {
                    "failed": ("falló", "bold #ef476f"),
                    "timeout": ("timeout", "bold #c77dff"),
                    "skipped": ("omit.", "dim"),
                    "incompatible_schema": ("esquema", "bold #ff9f1c"),
                }
                lbl, lbl_style = label_map[st]
                tot_cell = Text(lbl, style=lbl_style)
            else:
                count_val = len(rs.visible_findings)
                tot_style = severity.STYLE[worst_sev] if (worst_sev and count_val > 0) else "dim #06d6a0"
                tot_cell = Text(str(count_val), style=tot_style)

            new_set = set(entry.new_ids)
            vis_new = sum(1 for f in rs.visible_findings if f.id in new_set)
            if vis_new > 0:
                new_cell = Text(f"+{vis_new}", style="bold #ff5d8f")
            elif entry.first_scan and st in ("ok", "partial"):
                new_cell = Text("1er", style="italic #4cc9f0")
            else:
                new_cell = Text("·", style="dim")

            repos_tbl.add_row(
                Text(icon_char, style=icon_style),
                name_cell,
                tot_cell,
                new_cell,
                key=entry.repo_id,
            )

        target_rs = self.snapshot.repos[selected_idx]
        repos_tbl.move_cursor(row=selected_idx)
        self.show_repo(target_rs.entry.repo_id, keep_finding=keep_finding)

    def _show_empty_welcome(self) -> None:
        self.query_one("#repo-banner", Static).update(
            Text(" Bienvenido a SecDash — Aún no hay escaneos indexados ", style="bold #0b0e14 on #4cc9f0")
        )
        self.query_one("#findings", DataTable).clear()
        guide = (
            "[bold #4cc9f0]Primeros pasos para comenzar:[/bold #4cc9f0]\n\n"
            "1. Pulsa [bold #00f5d4]d[/bold #00f5d4] aquí mismo para abrir el [bold]Explorador de Directorios[/bold], "
            "ver todos tus repositorios Git (analizados o pendientes) y lanzar escaneos en vivo.\n\n"
            "2. O inicializa tu configuración global en [bold]~/.secdash[/bold]:\n"
            "   [bold #06d6a0]uv run --project ./dashboard secdash init[/bold #06d6a0]\n\n"
            "3. También puedes ejecutar el orquestador por consola:\n"
            "   [bold #06d6a0]bash bin/run-all.sh --only <ruta-a-un-repo>[/bold #06d6a0]\n\n"
            "4. Pulsa [bold]R[/bold] aquí mismo (o espera el auto-refresco) para explorar los resultados."
        )
        self.query_one("#detail", Static).update(Text.from_markup(guide))
        self.query_one("#report", MarkdownViewer).document.update("# Sin reportes disponibles todavía")

    def show_repo(self, repo_id: str, *, keep_finding: str | None = None) -> None:
        """Actualiza el banner, la tabla de hallazgos, el detalle y los reportes Markdown del repo activo."""
        rs = self._repo_map.get(repo_id)
        if rs is None:
            return
        self.selected_repo_id = repo_id
        self.query_one("#repo-banner", Static).update(
            build_repo_banner_text(rs, show_hidden=self.show_hidden, only_new=self.only_new)
        )
        self._refresh_findings_table(rs, keep_finding=keep_finding)
        self._refresh_reports_selector(rs)

    def _refresh_findings_table(self, rs: RepoState, *, keep_finding: str | None = None) -> None:
        findings_tbl = self.query_one("#findings", DataTable)
        findings_tbl.clear()
        self._finding_map.clear()

        query: FilterQuery = parse_filter(self.filter_text)
        include_hidden = self.show_hidden or query.requires_hidden
        candidates: list[Finding] = list(rs.visible_findings)
        if include_hidden:
            candidates.extend(rs.hidden_findings)

        candidates.sort(key=lambda f: (severity.rank(f.severity), f.file, f.line or 0, f.rule))
        new_set = set(rs.entry.new_ids)

        filtered: list[Finding] = []
        for f in candidates:
            is_new = f.id in new_set
            if self.only_new and not is_new:
                continue
            triage = rs.triage_by_id.get(f.id)
            if matches_finding(
                f,
                query,
                repo_name=rs.entry.name,
                repo_id=rs.entry.repo_id,
                is_new=is_new,
                triage=triage,
            ):
                filtered.append(f)

        selected_idx = 0
        for idx, f in enumerate(filtered):
            self._finding_map[f.id] = f
            if keep_finding and f.id == keep_finding:
                selected_idx = idx

            is_new = f.id in new_set
            triage = rs.triage_by_id.get(f.id)
            short_rule = f.rule if len(f.rule) <= 38 else ("…" + f.rule[-37:])
            short_file = f.file if len(f.file) <= 34 else ("…" + f.file[-33:])
            extra_tools = len(f.all_tools) - 1
            tool_label = f"{f.tool} +{extra_tools}" if extra_tools > 0 else f.tool

            findings_tbl.add_row(
                format_severity_cell(f.severity),
                tool_label,
                short_rule,
                short_file,
                str(f.line or "—"),
                format_finding_status_cell(f, is_new=is_new, triage=triage),
                key=f.id,
            )

        if filtered:
            chosen = filtered[selected_idx]
            findings_tbl.move_cursor(row=selected_idx)
            self.show_detail(chosen.id)
        else:
            self.selected_finding_id = None
            self.show_detail(None)

    def _read_repo_log_tail(self, rs: RepoState, max_lines: int = 30) -> str:
        if not rs.entry.log or self.snapshot.base_run is None:
            return ""
        # Buscar el archivo de log en las corridas desde la más reciente
        runs_dir = self.secdash_home / "runs"
        if not runs_dir.is_dir():
            return ""
        for run_folder in sorted(runs_dir.iterdir(), reverse=True):
            candidate = run_folder / rs.entry.log
            if candidate.is_file():
                try:
                    lines = candidate.read_text(encoding="utf-8", errors="replace").splitlines()
                    return "\n".join(lines[-max_lines:])
                except OSError:
                    return ""
        return ""

    def show_detail(self, finding_id: str | None) -> None:
        """Renderiza la pestaña Detalle para el hallazgo seleccionado (o el resumen de error/corregidos)."""
        if self.selected_repo_id is None:
            return
        rs = self._repo_map.get(self.selected_repo_id)
        if rs is None:
            return

        self.selected_finding_id = finding_id
        finding = self._finding_map.get(finding_id) if finding_id else None
        log_tail = ""
        if finding is None and rs.entry.status in ("failed", "timeout"):
            log_tail = self._read_repo_log_tail(rs)

        detail_widget = self.query_one("#detail", Static)
        detail_widget.update(build_finding_detail_text(rs, finding, run_log_tail=log_tail))

    def _refresh_reports_selector(self, rs: RepoState) -> None:
        select_widget = self.query_one("#report-select", Select)
        viewer = self.query_one("#report", MarkdownViewer)

        out_dir = Path(rs.entry.out_dir) if rs.entry.out_dir else None
        options: list[tuple[str, str]] = []

        if out_dir and out_dir.is_dir():
            if (out_dir / "summary.md").is_file():
                options.append(("Resumen general (summary.md)", "summary.md"))
            if rs.scan:
                for tool in rs.scan.tools:
                    if tool.report and (out_dir / tool.report).is_file():
                        cnt = f"{tool.total}" if tool.total is not None else tool.status
                        options.append((f"{tool.label} ({cnt}) — {tool.report}", tool.report))
            else:
                for md_name in (
                    "trivy.md",
                    "gitleaks.md",
                    "semgrep.md",
                    "npm-audit.md",
                    "composer-audit.md",
                    "osv-scanner.md",
                    "hadolint.md",
                ):
                    if (out_dir / md_name).is_file():
                        options.append((md_name, md_name))

        self._suppress_report_event = True
        try:
            select_widget.set_options(options)
            if options and out_dir is not None:
                first_file = options[0][1]
                select_widget.value = first_file
                self._load_markdown_file(out_dir / first_file)
            else:
                viewer.document.update(
                    "# Reportes no disponibles\n\n_No existen archivos Markdown en disco para este repositorio._"
                )
        finally:
            self._suppress_report_event = False

    def _load_markdown_file(self, md_path: Path) -> None:
        viewer = self.query_one("#report", MarkdownViewer)
        try:
            content = md_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            content = f"# Error al leer reporte\n\nNo se pudo abrir `{md_path}`: {exc}"
        viewer.document.update(content)

    def _populate_history_tab(self) -> None:
        runs = load_run_history(self.secdash_home, limit=30)
        spark = self.query_one("#trend", Sparkline)
        history_tbl = self.query_one("#history", DataTable)
        history_tbl.clear()

        if not runs:
            spark.data = [0.0]
            return

        spark.data = [float(r.totals.findings) for r in runs]
        for r in reversed(runs):
            new_txt = Text(f"+{r.totals.new}", style="bold #ff5d8f") if r.totals.new > 0 else Text("0", style="dim")
            fix_txt = Text(f"-{r.totals.fixed}", style="bold #06d6a0") if r.totals.fixed > 0 else Text("0", style="dim")
            fail_txt = Text(str(r.totals.failed), style="bold #ef476f") if r.totals.failed > 0 else Text("0", style="dim")
            history_tbl.add_row(
                r.run_id,
                r.kind,
                str(r.totals.repos),
                str(r.totals.with_findings),
                str(r.totals.findings),
                new_txt,
                fix_txt,
                fail_txt,
                key=r.run_id,
            )

    # --- Eventos de Widgets -------------------------------------------------------

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key is None or event.row_key.value is None:
            return
        key_val = str(event.row_key.value)
        if event.data_table.id == "repos":
            if key_val != self.selected_repo_id:
                self.show_repo(key_val)
        elif event.data_table.id == "findings":
            if key_val != self.selected_finding_id:
                self.show_detail(key_val)

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id == "repos":
            self.query_one("#findings", DataTable).focus()
        elif event.data_table.id == "findings":
            self.query_one("#tabs", TabbedContent).active = "tab-detail"

    def on_input_changed(self, event: Input.Changed) -> None:
        if event.input.id == "filter":
            self.filter_text = event.value
            if self.selected_repo_id and self.selected_repo_id in self._repo_map:
                self._refresh_findings_table(self._repo_map[self.selected_repo_id])

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "filter":
            self.query_one("#findings", DataTable).focus()

    def on_select_changed(self, event: Select.Changed) -> None:
        if self._suppress_report_event or event.select.id != "report-select":
            return
        if not isinstance(event.value, str) or not self.selected_repo_id:
            return
        rs = self._repo_map.get(self.selected_repo_id)
        if rs and rs.entry.out_dir:
            candidate = Path(rs.entry.out_dir) / event.value
            if candidate.is_file():
                self._load_markdown_file(candidate)

    # --- Acciones de Teclado ------------------------------------------------------

    def action_focus_filter(self) -> None:
        self.query_one("#tabs", TabbedContent).active = "tab-findings"
        filter_input = self.query_one("#filter", Input)
        filter_input.add_class("-visible")
        filter_input.focus()

    def action_clear_or_unfocus_filter(self) -> None:
        filter_input = self.query_one("#filter", Input)
        if filter_input.has_class("-visible"):
            filter_input.value = ""
            self.filter_text = ""
            filter_input.remove_class("-visible")
            if self.selected_repo_id and self.selected_repo_id in self._repo_map:
                self._refresh_findings_table(self._repo_map[self.selected_repo_id])
            self.query_one("#findings", DataTable).focus()

    def action_toggle_new(self) -> None:
        self.only_new = not self.only_new
        if self.selected_repo_id:
            self.show_repo(self.selected_repo_id, keep_finding=self.selected_finding_id)
        state_msg = "Activado filtro: solo hallazgos nuevos" if self.only_new else "Mostrando todos los hallazgos"
        self.notify(state_msg)

    def action_toggle_hidden(self) -> None:
        self.show_hidden = not self.show_hidden
        if self.selected_repo_id:
            self.show_repo(self.selected_repo_id, keep_finding=self.selected_finding_id)
        state_msg = "Mostrando hallazgos ocultos por triage" if self.show_hidden else "Ocultando hallazgos con triage"
        self.notify(state_msg)

    def action_cycle_theme_mode(self) -> None:
        try:
            idx = THEME_CYCLE.index(self.theme)
            next_theme = THEME_CYCLE[(idx + 1) % len(THEME_CYCLE)]
        except ValueError:
            next_theme = THEME_CYCLE[0]
        self.theme = next_theme
        self._update_header_and_cards()
        self.notify(f"Tema visual cambiado a: {next_theme}")

    def action_reload_state(self) -> None:
        self.load_state()
        self.notify("Estado recargado desde disco.")

    def _current_repo_and_finding(self) -> tuple[RepoState | None, Finding | None]:
        rs = self._repo_map.get(self.selected_repo_id) if self.selected_repo_id else None
        finding = self._finding_map.get(self.selected_finding_id) if self.selected_finding_id else None
        return rs, finding

    def action_open_editor(self) -> None:
        rs, finding = self._current_repo_and_finding()
        if rs is None or finding is None:
            self.notify("Selecciona primero un hallazgo para abrirlo en el editor.", severity="warning")
            return
        opened, msg, fallback = open_in_editor(Path(rs.entry.path), finding, self.cfg)
        if fallback:
            self.copy_to_clipboard(fallback)
        self.notify(msg, severity="information" if opened else "warning")

    def action_copy_ref(self) -> None:
        rs, finding = self._current_repo_and_finding()
        if rs is None or finding is None:
            self.notify("Selecciona primero un hallazgo para copiar su referencia.", severity="warning")
            return
        ref = build_copy_reference(Path(rs.entry.path), finding)
        self.copy_to_clipboard(ref)
        self.notify(f"Copiado al portapapeles: {ref}")

    def action_triage(self) -> None:
        rs, finding = self._current_repo_and_finding()
        if rs is None or finding is None:
            self.notify("Selecciona un hallazgo para clasificarlo en Triage.", severity="warning")
            return

        current_entry = rs.triage_by_id.get(finding.id)
        repo_id = rs.entry.repo_id

        def _on_triage_result(result: tuple[TriageState | None, str] | None) -> None:
            if result is None:
                return
            chosen_state, note = result
            items = load_triage(self.secdash_home)
            t_key = f"{repo_id}:{finding.id}"
            if chosen_state is None:
                items.pop(t_key, None)
                save_triage(self.secdash_home, items)
                self.load_state(target_repo_id=repo_id, target_finding_id=finding.id)
                self.notify("Triage eliminado; el hallazgo vuelve a estar activo.")
            else:
                items[t_key] = TriageEntry(
                    state=chosen_state,
                    note=note,
                    date=date.today().isoformat(),
                    rule=finding.rule,
                    file=finding.file,
                )
                save_triage(self.secdash_home, items)
                self.load_state(target_repo_id=repo_id)
                lbl = "falso positivo" if chosen_state == "false_positive" else "riesgo aceptado"
                self.notify(f"Marcado como {lbl}.")

        self.push_screen(TriageModal(finding, current_entry), _on_triage_result)

    def action_global_view(self) -> None:
        if not self.snapshot.repos:
            self.notify("No hay repositorios cargados para la vista global.", severity="warning")
            return

        def _on_global_jump(selection: tuple[str, str] | None) -> None:
            if selection is None:
                return
            jump_repo_id, jump_finding_id = selection
            self.query_one("#tabs", TabbedContent).active = "tab-findings"
            self.load_state(target_repo_id=jump_repo_id, target_finding_id=jump_finding_id)

        self.push_screen(
            GlobalRulesScreen(self.snapshot.repos, self.cfg, show_hidden=self.show_hidden),
            _on_global_jump,
        )

    def action_rescan_repo(self) -> None:
        rs, _ = self._current_repo_and_finding()
        if rs is None or not rs.entry.path:
            self.notify("Selecciona un repositorio válido para re-escanear.", severity="warning")
            return
        if is_scan_locked(self.secdash_home):
            self.notify("Ya hay un escaneo diario o manual en curso (run.lock activo).", severity="warning")
            return

        repo_id = rs.entry.repo_id
        repo_name = rs.entry.name
        repo_path = Path(rs.entry.path)

        def _on_rescan_done(exit_code: int | None) -> None:
            self.load_state(target_repo_id=repo_id)
            updated_rs = self._repo_map.get(repo_id)
            if exit_code == 3:
                self.notify("No se pudo iniciar: hay otro escaneo en curso.", severity="warning")
            elif exit_code in (0, 1) and updated_rs is not None:
                cnt = len(updated_rs.visible_findings)
                self.notify(f"Re-escaneo listo ({repo_name}): {cnt} hallazgos activos.")
            elif exit_code is not None:
                self.notify(f"El re-escaneo terminó con código {exit_code}.", severity="error")

        def _on_scan_options(selected_tools: list[str] | None) -> None:
            if selected_tools is None:
                return
            self._last_selected_tools = list(selected_tools) if selected_tools else None
            self.push_screen(
                LiveScanModal(repo_name, repo_path, self.cfg, tools=selected_tools),
                _on_rescan_done,
            )

        self.push_screen(
            ScanOptionsModal(repo_name, initial_tools=self._last_selected_tools),
            _on_scan_options,
        )

    def _resolve_initial_explorer_dir(self) -> Path:
        if self._last_explored_dir is not None and self._last_explored_dir.is_dir():
            return self._last_explored_dir
        for root in self.cfg.scan_roots:
            if root.is_dir():
                return root
        return Path.cwd()

    def action_open_directory_explorer(self) -> None:
        initial_dir = self._resolve_initial_explorer_dir()

        def _on_explorer_closed(result: tuple[str | None, Path] | None) -> None:
            jump_repo_id: str | None = None
            if result is not None:
                jump_repo_id, last_dir = result
                self._last_explored_dir = last_dir
            self.load_state(target_repo_id=jump_repo_id)
            if jump_repo_id is not None:
                self.query_one("#tabs", TabbedContent).active = "tab-findings"

        self.push_screen(
            DirectoryExplorerScreen(
                initial_dir,
                secdash_home=self.secdash_home,
                config=self.cfg,
                snapshot=self.snapshot,
            ),
            _on_explorer_closed,
        )

    def action_show_tool_updates(self) -> None:
        def _on_tools_closed(updated_report: ToolCheckReport | None) -> None:
            if updated_report is not None:
                self.tool_report = updated_report
                self.query_one("#tool-status-bar", ToolStatusBar).set_report(updated_report)

        self.push_screen(ToolUpdatesModal(self.cfg, self.tool_report), _on_tools_closed)

    def action_show_help(self) -> None:
        self.push_screen(HelpModal())
