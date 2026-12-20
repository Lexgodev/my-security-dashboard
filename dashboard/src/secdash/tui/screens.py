"""Pantallas modales y secundarias de la TUI: Triage, Vista Global, Explorador de Directorios, Escaneo y Ayuda."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Sequence
from pathlib import Path

from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen, Screen
from textual.widgets import (
    Button,
    DataTable,
    DirectoryTree,
    Footer,
    Header,
    Input,
    Label,
    RadioButton,
    RadioSet,
    RichLog,
    Select,
    SelectionList,
    Static,
)
from textual.widgets.selection_list import Selection

from secdash import severity
from secdash.actions import build_copy_reference, open_in_editor, run_repo_rescan
from secdash.config import ALL_SCANNER_TOOL_IDS, SCANNER_TOOLS, SecDashConfig, normalize_host_path
from secdash.discover import PRUNE_DIR_NAMES, DiscoveredRepo, discover_repositories
from secdash.models import Finding, RepoState, SeverityLevel, TriageEntry, TriageState
from secdash.state import DashboardSnapshot, load_current_state
from secdash.store import is_scan_locked
from secdash.toolcheck import ToolCheckReport, ToolVersionItem, check_all_tools, pull_docker_images
from secdash.tui.widgets import format_severity_cell, format_tool_status_badge


class TriageModal(ModalScreen[tuple[TriageState | None, str] | None]):
    """Ventana modal (tecla 'f') para clasificar un hallazgo como falso positivo, aceptado o activo."""

    BINDINGS = [
        Binding("escape", "cancel", "Cancelar"),
    ]

    def __init__(self, finding: Finding, current: TriageEntry | None = None) -> None:
        super().__init__()
        self.finding = finding
        self.current = current

    def compose(self) -> ComposeResult:
        current_state = self.current.state if self.current else None
        initial_note = self.current.note if self.current else ""

        with Vertical(classes="modal-dialog"):
            yield Label("Gestión de Triage del Hallazgo", classes="modal-title")
            yield Static(
                f"Regla: {self.finding.rule}\n"
                f"Archivo: {self.finding.file}:{self.finding.line or 1}  ·  ID: {self.finding.id}",
                classes="modal-subtitle",
            )
            with RadioSet(id="triage-state"):
                yield RadioButton(
                    "Falso positivo (ocultar en vistas normales)",
                    value=(current_state in (None, "false_positive")),
                    id="rb-fp",
                )
                yield RadioButton(
                    "Riesgo aceptado / mitigado (ocultar en vistas normales)",
                    value=(current_state == "accepted"),
                    id="rb-accepted",
                )
                yield RadioButton(
                    "Activo / Quitar triage (mostrar siempre)",
                    value=False,
                    id="rb-clear",
                )
            yield Label("Nota o justificación:", classes="modal-field-label")
            yield Input(
                value=initial_note,
                placeholder="Ej. Ruta interna sin entrada de usuario / clave de test ficticia…",
                id="triage-note",
            )
            with Horizontal(classes="modal-buttons"):
                yield Button("Guardar", variant="primary", id="btn-save")
                yield Button("Cancelar (Esc)", variant="default", id="btn-cancel")

    def on_mount(self) -> None:
        self.query_one("#triage-note", Input).focus()

    def _submit(self) -> None:
        radio_set = self.query_one("#triage-state", RadioSet)
        note = self.query_one("#triage-note", Input).value.strip()
        pressed = radio_set.pressed_button
        chosen_id = pressed.id if pressed is not None else "rb-fp"

        if chosen_id == "rb-clear":
            self.dismiss((None, ""))
        elif chosen_id == "rb-accepted":
            self.dismiss(("accepted", note))
        else:
            self.dismiss(("false_positive", note))

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-save":
            self._submit()
        elif event.button.id == "btn-cancel":
            self.dismiss(None)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "triage-note":
            self._submit()

    def action_cancel(self) -> None:
        self.dismiss(None)


class ScanOptionsModal(ModalScreen[list[str] | None]):
    """Modal para elegir entre escaneo completo (todas las herramientas) o herramientas específicas."""

    BINDINGS = [
        Binding("escape", "cancel", "Cancelar"),
    ]

    def __init__(
        self,
        target_summary: str,
        *,
        initial_tools: Sequence[str] | None = None,
    ) -> None:
        super().__init__()
        self.target_summary = target_summary
        cleaned = [t for t in (initial_tools or ()) if t in ALL_SCANNER_TOOL_IDS]
        self._use_custom = bool(cleaned and set(cleaned) != set(ALL_SCANNER_TOOL_IDS))
        self._initial_selected = set(cleaned) if self._use_custom else {"gitleaks"}

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-dialog modal-wide"):
            yield Label("Opciones de Escaneo", classes="modal-title")
            yield Static(f"Objetivo: {self.target_summary}", classes="modal-subtitle")
            with RadioSet(id="scan-mode"):
                yield RadioButton(
                    "Escaneo completo (todas las herramientas)",
                    value=not self._use_custom,
                    id="rb-scan-all",
                )
                yield RadioButton(
                    "Seleccionar herramientas específicas",
                    value=self._use_custom,
                    id="rb-scan-custom",
                )
            yield Label(
                "Herramientas a ejecutar (Espacio para marcar/desmarcar):",
                classes="modal-field-label",
            )
            selections = [
                Selection(f"{label} — {desc}", tool_id, initial_state=(tool_id in self._initial_selected))
                for tool_id, label, desc in SCANNER_TOOLS
            ]
            yield SelectionList[str](*selections, id="scan-tools-list", disabled=not self._use_custom)
            with Horizontal(classes="modal-buttons"):
                yield Button("Iniciar escaneo", variant="primary", id="btn-start-scan")
                yield Button("Cancelar (Esc)", variant="default", id="btn-cancel-scan-opts")

    def on_mount(self) -> None:
        if self._use_custom:
            self.query_one("#scan-tools-list", SelectionList).focus()
        else:
            self.query_one("#btn-start-scan", Button).focus()

    def on_radio_set_changed(self, event: RadioSet.Changed) -> None:
        if event.radio_set.id != "scan-mode":
            return
        tools_list = self.query_one("#scan-tools-list", SelectionList)
        is_custom = event.pressed.id == "rb-scan-custom"
        tools_list.disabled = not is_custom
        if is_custom:
            tools_list.focus()

    def _submit(self) -> None:
        radio_set = self.query_one("#scan-mode", RadioSet)
        pressed = radio_set.pressed_button
        if pressed is not None and pressed.id == "rb-scan-custom":
            selected = list(self.query_one("#scan-tools-list", SelectionList).selected)
            if not selected:
                self.notify("Selecciona al menos una herramienta para escanear.", severity="warning")
                return
            self.dismiss(selected)
            return
        self.dismiss([])

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-start-scan":
            self._submit()
        elif event.button.id == "btn-cancel-scan-opts":
            self.dismiss(None)

    def action_cancel(self) -> None:
        self.dismiss(None)


class LiveScanModal(ModalScreen[int | None]):
    """Consola en tiempo real (tecla 'r') que transmite el escaneo de uno o varios repositorios."""

    BINDINGS = [
        Binding("escape", "close_if_done", "Cerrar"),
        Binding("enter", "close_if_done", "Cerrar", show=False),
    ]

    def __init__(
        self,
        repo_name: str,
        repo_path: Path,
        config: SecDashConfig,
        *,
        targets: Sequence[tuple[str, Path]] | None = None,
        tools: Sequence[str] | None = None,
    ) -> None:
        super().__init__()
        self.targets: list[tuple[str, Path]] = list(targets) if targets else [(repo_name, repo_path)]
        self.repo_name = self.targets[0][0]
        self.repo_path = self.targets[0][1]
        self.config = config
        self.tools: list[str] = [t for t in (tools or ()) if t]
        self._exit_code: int | None = None
        self._finished = False
        self._dismissed = False

    def compose(self) -> ComposeResult:
        total = len(self.targets)
        initial_title = (
            f"⟳ Escaneando repositorio: {self.repo_name}"
            if total == 1
            else f"⟳ Escaneando lote [1/{total}]: {self.repo_name}"
        )
        tools_desc = ", ".join(self.tools) if self.tools else "todas"
        with Vertical(classes="modal-dialog modal-wide"):
            yield Label(initial_title, id="scan-title", classes="modal-title")
            yield Static(f"Preparando contenedores Docker (herramientas: {tools_desc})…", id="scan-step", classes="modal-subtitle")
            yield RichLog(id="scan-log", wrap=True, highlight=False, markup=False)
            with Horizontal(classes="modal-buttons"):
                yield Button("Ejecutando…", id="btn-close-scan", variant="primary", disabled=True)

    def on_mount(self) -> None:
        self._execute_scan()

    def _set_active_target(self, idx: int, total: int, name: str, path: Path) -> None:
        title = self.query_one("#scan-title", Label)
        step = self.query_one("#scan-step", Static)
        log_widget = self.query_one("#scan-log", RichLog)
        if total > 1:
            title.update(f"⟳ Escaneando lote [{idx}/{total}]: {name}")
            step.update(f"Iniciando análisis en {path.as_posix()}…")
            if idx > 1:
                log_widget.write("")
            log_widget.write(f"━━━ [{idx}/{total}] {name} ({path.as_posix()}) ━━━")

    def _append_line(self, line: str) -> None:
        log_widget = self.query_one("#scan-log", RichLog)
        log_widget.write(line)

        step_label = self.query_one("#scan-step", Static)
        if "Checking tool container versions" in line:
            step_label.update("Chequeando actualizaciones de contenedores de herramientas…")
        elif "Trivy (" in line:
            step_label.update("Ejecutando Trivy (CVEs y misconfiguraciones)…")
        elif "Gitleaks (" in line:
            step_label.update("Ejecutando Gitleaks (historial Git y árbol actual)…")
        elif "Semgrep (" in line:
            step_label.update("Ejecutando Semgrep (análisis estático SAST)…")
        elif "npm audit (" in line:
            step_label.update("Ejecutando npm audit (dependencias Node.js)…")
        elif "composer audit (" in line:
            step_label.update("Ejecutando composer audit (dependencias PHP / Packagist)…")
        elif "OSV-Scanner (" in line:
            step_label.update("Ejecutando OSV-Scanner (vulnerabilidades OSV.dev)…")
        elif "Hadolint (" in line:
            step_label.update("Ejecutando Hadolint (seguridad en Dockerfiles)…")
        elif "Building Markdown reports" in line:
            step_label.update("Generando reportes Markdown y deduplicando CVEs en summary.json…")
        elif "Resumen:" in line:
            step_label.update(line)

    def _finish_scan(self, rc: int) -> None:
        self._exit_code = rc
        self._finished = True
        title = self.query_one("#scan-title", Label)
        step = self.query_one("#scan-step", Static)
        btn = self.query_one("#btn-close-scan", Button)
        btn.disabled = False
        btn.label = "Cerrar y actualizar (Enter / Esc)"
        btn.focus()

        total = len(self.targets)
        target_desc = self.repo_name if total == 1 else f"{total} repositorios"

        if rc == 0:
            title.update(f"✔ Escaneo completado: {target_desc}")
        elif rc == 3:
            title.update(f"🔒 Escaneo bloqueado: {target_desc}")
            step.update("Ya hay un escaneo diario o manual en curso (run.lock activo).")
        else:
            title.update(f"⚠ Escaneo finalizado con advertencias/errores (código {rc}): {target_desc}")

    @work(thread=True)
    def _execute_scan(self) -> None:
        def handle_line(text: str) -> None:
            self.app.call_from_thread(self._append_line, text)

        total = len(self.targets)
        any_failed = False
        last_rc = 0
        for idx, (t_name, t_path) in enumerate(self.targets, start=1):
            self.app.call_from_thread(self._set_active_target, idx, total, t_name, t_path)
            rc = run_repo_rescan(t_path, self.config, on_line=handle_line, tools=self.tools)
            last_rc = rc
            if rc == 3:
                self.app.call_from_thread(self._finish_scan, 3)
                return
            if rc != 0:
                any_failed = True

        final_rc = last_rc if total == 1 else (1 if any_failed else 0)
        self.app.call_from_thread(self._finish_scan, final_rc)

    def _close_modal(self) -> None:
        if self._finished and not self._dismissed:
            self._dismissed = True
            self.dismiss(self._exit_code)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-close-scan" and self._finished:
            self._close_modal()

    def action_close_if_done(self) -> None:
        if self._finished:
            self._close_modal()
        else:
            self.notify("Espera a que termine el contenedor actual antes de cerrar.", severity="warning")


class FoldersOnlyTree(DirectoryTree):
    """Árbol de navegación que muestra únicamente subdirectorios relevantes."""

    def filter_paths(self, paths: Iterable[Path]) -> Iterable[Path]:
        filtered: list[Path] = []
        for path in paths:
            try:
                if path.is_dir() and not path.name.startswith(".") and path.name not in PRUNE_DIR_NAMES:
                    filtered.append(path)
            except OSError:
                continue
        return filtered


class DirectoryExplorerScreen(Screen[tuple[str | None, Path]]):
    """Explorador interactivo (tecla 'd') para elegir un directorio, ver sus repositorios y lanzar escaneos."""

    BINDINGS = [
        Binding("escape", "escape_or_close", "Volver"),
        Binding("q", "close_explorer", "Volver"),
        Binding("d", "close_explorer", "Volver", show=False),
        Binding("space", "toggle_mark", "Marcar"),
        Binding("r", "scan_selected", "Escanear"),
        Binding("p", "scan_pending", "Pendientes"),
        Binding("a", "scan_all", "Todos"),
        Binding("u", "parent_dir", "Subir nivel"),
        Binding("l", "focus_path_input", "Editar ruta"),
    ]

    def __init__(
        self,
        initial_dir: Path,
        *,
        secdash_home: Path,
        config: SecDashConfig,
        snapshot: DashboardSnapshot | None = None,
    ) -> None:
        super().__init__()
        self.secdash_home = secdash_home
        self.config = config
        self.snapshot = snapshot if snapshot is not None else load_current_state(secdash_home)
        self.current_dir: Path = self._resolve_safe_dir(initial_dir)
        self._discovered: list[DiscoveredRepo] = []
        self._repo_by_key: dict[str, DiscoveredRepo] = {}
        self._selected_paths: set[str] = set()

    @staticmethod
    def _resolve_safe_dir(candidate: Path) -> Path:
        norm = normalize_host_path(candidate)
        if norm:
            p = Path(norm)
            if p.is_dir():
                return p
        cwd = Path(normalize_host_path(Path.cwd()))
        if cwd.is_dir():
            return cwd
        return Path(normalize_host_path(Path.home()))

    def _build_root_options(self) -> list[tuple[str, str]]:
        seen: set[str] = set()
        options: list[tuple[str, str]] = []
        candidates = [self.current_dir, *self.config.scan_roots, Path.cwd()]
        for item in candidates:
            norm = normalize_host_path(item)
            if not norm:
                continue
            key = norm.rstrip("/").lower()
            if key in seen or not Path(norm).is_dir():
                continue
            seen.add(key)
            options.append((norm, norm))
        return options

    def compose(self) -> ComposeResult:
        root_options = self._build_root_options()
        yield Header(show_clock=True)
        yield Static(
            " EXPLORADOR DE DIRECTORIOS Y REPOSITORIOS — Elige carpeta, revisa si fueron analizados y lanza escaneos "
            "(Espacio marca · r escanea · p pendientes · a todos · Enter abre/escanea · Esc vuelve)",
            id="dir-banner",
        )
        with Horizontal(id="dir-toolbar"):
            yield Button("↑ Nivel sup. (u)", id="btn-dir-up", variant="default")
            yield Input(
                value=self.current_dir.as_posix(),
                placeholder="Escribe o pega la ruta de un directorio y pulsa Enter…",
                id="dir-path-input",
            )
            yield Button("Explorar", id="btn-dir-load", variant="primary")
            yield Select[str](
                root_options,
                value=self.current_dir.as_posix() if root_options else Select.BLANK,
                prompt="Raíces rápidas",
                allow_blank=True,
                id="dir-roots-select",
            )
        with Horizontal(id="dir-body"):
            with Vertical(id="dir-tree-pane"):
                yield Label("Subdirectorios (Enter abre):", classes="dir-pane-label")
                yield FoldersOnlyTree(self.current_dir, id="dir-tree")
            with Vertical(id="dir-repos-pane"):
                with Horizontal(id="dir-summary-bar"):
                    yield Static("Buscando repositorios Git…", id="dir-summary")
                yield DataTable(id="dir-repos-table", cursor_type="row", zebra_stripes=True)
                with Horizontal(id="dir-actions"):
                    yield Button("Escanear sel./actual (r)", id="btn-scan-selected", variant="primary")
                    yield Button("Escanear no analizados (p)", id="btn-scan-pending", variant="warning")
                    yield Button("Escanear todos (a)", id="btn-scan-all", variant="default")
        yield Footer()

    def on_mount(self) -> None:
        tbl = self.query_one("#dir-repos-table", DataTable)
        tbl.add_columns("Sel", "Estado", "Repositorio", "Rama", "Hallazgos", "Último Escaneo")
        self._refresh_repos()
        tbl.focus()

    def _set_directory(self, target_dir: Path, *, update_tree_root: bool = True) -> None:
        norm_str = normalize_host_path(target_dir)
        if not norm_str:
            self.notify("Ingresa una ruta de directorio válida.", severity="warning")
            return
        candidate = Path(norm_str)
        if not candidate.is_dir():
            self.notify(f"El directorio no existe: {candidate.as_posix()}", severity="warning")
            return

        self.current_dir = candidate
        self._selected_paths.clear()
        self.query_one("#dir-path-input", Input).value = candidate.as_posix()

        if update_tree_root:
            tree = self.query_one("#dir-tree", FoldersOnlyTree)
            tree.path = candidate

        self._sync_root_selector()
        self._refresh_repos()

    def _sync_root_selector(self) -> None:
        select_widget = self.query_one("#dir-roots-select", Select)
        options = self._build_root_options()
        curr_posix = self.current_dir.as_posix()
        matching = next((val for _, val in options if val.rstrip("/").lower() == curr_posix.rstrip("/").lower()), None)
        with select_widget.prevent(Select.Changed):
            select_widget.set_options(options)
            select_widget.value = matching if matching is not None else Select.BLANK

    @staticmethod
    def _format_analysis_badge(repo: DiscoveredRepo) -> Text:
        if repo.analysis_state == "analyzed":
            if repo.findings_count and repo.findings_count > 0:
                return Text("✔ Analizado", style="bold #ffb703")
            return Text("✔ Analizado", style="bold #06d6a0")
        if repo.analysis_state == "analyzed_local":
            return Text("✔ Analizado (local)", style="bold #4cc9f0")
        if repo.analysis_state == "failed":
            lbl = "⏱ Timeout" if repo.last_status == "timeout" else "✖ Falló"
            return Text(lbl, style="bold #ef476f")
        if repo.analysis_state == "ignored":
            return Text("⊘ Ignorado", style="dim #6c757d")
        return Text("○ No analizado", style="bold #94a3b8")

    @staticmethod
    def _format_findings_cell(repo: DiscoveredRepo) -> Text:
        if repo.findings_count is None:
            return Text("—", style="dim")
        if repo.findings_count == 0:
            return Text("0 (limpio)", style="bold #06d6a0")
        sev = repo.worst_severity or "INFO"
        out = Text(f"{repo.findings_count} ", style="bold")
        out.append(f" {severity.BADGE[sev]} ", style=severity.STYLE[sev])
        return out

    def _update_summary_banner(self) -> None:
        total = len(self._discovered)
        analyzed = sum(1 for r in self._discovered if r.is_analyzed)
        pending = sum(1 for r in self._discovered if r.analysis_state in ("unscanned", "failed") and not r.ignored)
        ignored = sum(1 for r in self._discovered if r.ignored)
        marked = len(self._selected_paths)

        summary = Text()
        summary.append(f" {self.current_dir.as_posix()} ", style="bold #0b0e14 on #4cc9f0")
        summary.append(f"   {total} repositorios", style="bold")
        summary.append(f" · {analyzed} analizados", style="bold #06d6a0" if analyzed else "dim")
        summary.append(f" · {pending} sin analizar", style="bold #ffb703" if pending else "dim")
        if ignored:
            summary.append(f" · {ignored} scanignore", style="dim")
        if marked:
            summary.append(f"   [{marked} marcados]", style="bold #00f5d4")
        self.query_one("#dir-summary", Static).update(summary)

    def _refresh_repos(self, *, keep_key: str | None = None) -> None:
        tbl = self.query_one("#dir-repos-table", DataTable)
        target_key = keep_key or self._highlighted_row_key()
        tbl.clear()
        self._repo_by_key.clear()

        self._discovered = discover_repositories(
            self.current_dir,
            secdash_home=self.secdash_home,
            snapshot=self.snapshot,
            max_depth=self.config.max_depth,
        )
        valid_keys = {r.path.as_posix().rstrip("/").lower() for r in self._discovered}
        self._selected_paths.intersection_update(valid_keys)
        self._update_summary_banner()

        if not self._discovered:
            return

        selected_row_idx = 0
        for idx, repo in enumerate(self._discovered):
            row_key = repo.path.as_posix().rstrip("/").lower()
            self._repo_by_key[row_key] = repo
            if target_key and row_key == target_key:
                selected_row_idx = idx

            is_marked = row_key in self._selected_paths
            mark_cell = Text("[✓]", style="bold #00f5d4") if is_marked else Text("[ ]", style="dim")

            repo_label = Text(repo.rel_path, style="bold" if not repo.ignored else "dim")
            if repo.ignored and repo.analysis_state != "ignored":
                repo_label.append(" (scanignore)", style="dim")

            tbl.add_row(
                mark_cell,
                self._format_analysis_badge(repo),
                repo_label,
                Text(repo.branch or "—", style="#e2e8f0" if repo.branch else "dim"),
                self._format_findings_cell(repo),
                Text(repo.last_scanned or "Nunca", style="#94a3b8" if repo.last_scanned else "dim"),
                key=row_key,
            )

        tbl.move_cursor(row=selected_row_idx)

    def _highlighted_row_key(self) -> str | None:
        tbl = self.query_one("#dir-repos-table", DataTable)
        if tbl.row_count == 0:
            return None
        try:
            row_key, _ = tbl.coordinate_to_cell_key(tbl.cursor_coordinate)
            return str(row_key.value) if row_key.value is not None else None
        except Exception:
            return None

    def _launch_targets_scan(self, repos: Sequence[DiscoveredRepo]) -> None:
        if not repos:
            self.notify("No hay repositorios aplicables para escanear en esta selección.", severity="warning")
            return
        if is_scan_locked(self.secdash_home):
            self.notify("Ya hay un escaneo diario o manual en curso (run.lock activo).", severity="warning")
            return

        keep_key = self._highlighted_row_key()
        targets = [(r.name, r.path) for r in repos]
        first_name, first_path = targets[0]

        def _on_scan_finished(exit_code: int | None) -> None:
            self.snapshot = load_current_state(self.secdash_home)
            if exit_code in (0, 1):
                self._selected_paths.clear()
            self._refresh_repos(keep_key=keep_key)
            if exit_code == 3:
                self.notify("No se pudo iniciar: otro escaneo mantiene run.lock.", severity="warning")
            elif exit_code == 0:
                self.notify(f"Escaneo completado correctamente ({len(targets)} repositorio(s)).")
            elif exit_code is not None:
                self.notify(
                    f"Escaneo finalizado con código {exit_code}; revisa el estado actualizado.",
                    severity="warning",
                )
            self.query_one("#dir-repos-table", DataTable).focus()

        def _on_scan_options(selected_tools: list[str] | None) -> None:
            if selected_tools is None:
                self.query_one("#dir-repos-table", DataTable).focus()
                return
            remembered = list(selected_tools) if selected_tools else None
            if hasattr(self.app, "_last_selected_tools"):
                self.app._last_selected_tools = remembered
            self.app.push_screen(
                LiveScanModal(first_name, first_path, self.config, targets=targets, tools=selected_tools),
                _on_scan_finished,
            )

        target_summary = first_name if len(targets) == 1 else f"{len(targets)} repositorios"
        initial_tools = getattr(self.app, "_last_selected_tools", None)
        self.app.push_screen(
            ScanOptionsModal(target_summary, initial_tools=initial_tools),
            _on_scan_options,
        )

    # --- Eventos de Widgets -------------------------------------------------------

    def on_directory_tree_directory_selected(self, event: DirectoryTree.DirectorySelected) -> None:
        event.stop()
        self._set_directory(event.path, update_tree_root=False)

    def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "dir-path-input":
            self._set_directory(Path(event.value), update_tree_root=True)
            self.query_one("#dir-repos-table", DataTable).focus()

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id != "dir-roots-select":
            return
        if isinstance(event.value, str) and event.value:
            norm_val = normalize_host_path(event.value)
            if norm_val.rstrip("/").lower() == self.current_dir.as_posix().rstrip("/").lower():
                return
            self._set_directory(Path(norm_val), update_tree_root=True)
            self.query_one("#dir-repos-table", DataTable).focus()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        btn_id = event.button.id
        if btn_id == "btn-dir-up":
            self.action_parent_dir()
        elif btn_id == "btn-dir-load":
            raw_val = self.query_one("#dir-path-input", Input).value
            self._set_directory(Path(raw_val), update_tree_root=True)
            self.query_one("#dir-repos-table", DataTable).focus()
        elif btn_id == "btn-scan-selected":
            self.action_scan_selected()
        elif btn_id == "btn-scan-pending":
            self.action_scan_pending()
        elif btn_id == "btn-scan-all":
            self.action_scan_all()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.data_table.id != "dir-repos-table" or event.row_key is None or event.row_key.value is None:
            return
        repo = self._repo_by_key.get(str(event.row_key.value))
        if repo is None:
            return
        if repo.analysis_state == "analyzed" and repo.repo_id:
            self.dismiss((repo.repo_id, self.current_dir))
        else:
            self._launch_targets_scan([repo])

    # --- Acciones de Teclado ------------------------------------------------------

    def action_toggle_mark(self) -> None:
        tree = self.query_one("#dir-tree", FoldersOnlyTree)
        if self.focused is tree:
            tree.action_toggle_node()
            return
        row_key = self._highlighted_row_key()
        if row_key is None:
            return
        if row_key in self._selected_paths:
            self._selected_paths.remove(row_key)
        else:
            self._selected_paths.add(row_key)
        self._refresh_repos(keep_key=row_key)

    def action_scan_selected(self) -> None:
        if self._selected_paths:
            chosen = [r for r in self._discovered if r.path.as_posix().rstrip("/").lower() in self._selected_paths]
            self._launch_targets_scan(chosen)
            return
        row_key = self._highlighted_row_key()
        repo = self._repo_by_key.get(row_key) if row_key else None
        if repo is None:
            self.notify("Selecciona un repositorio de la tabla para escanear.", severity="warning")
            return
        self._launch_targets_scan([repo])

    def action_scan_pending(self) -> None:
        pending = [
            r for r in self._discovered if r.analysis_state in ("unscanned", "failed") and not r.ignored
        ]
        if not pending:
            self.notify("Todos los repositorios activos de este directorio ya fueron analizados.")
            return
        self._launch_targets_scan(pending)

    def action_scan_all(self) -> None:
        active = [r for r in self._discovered if not r.ignored]
        if not active:
            self.notify("No hay repositorios activos (no ignorados) en este directorio.", severity="warning")
            return
        self._launch_targets_scan(active)

    def action_parent_dir(self) -> None:
        parent = self.current_dir.parent
        if parent == self.current_dir:
            self.notify("Ya te encuentras en el directorio raíz de la unidad.")
            return
        self._set_directory(parent, update_tree_root=True)

    def action_focus_path_input(self) -> None:
        path_input = self.query_one("#dir-path-input", Input)
        path_input.focus()

    def action_escape_or_close(self) -> None:
        path_input = self.query_one("#dir-path-input", Input)
        if self.focused is path_input:
            path_input.value = self.current_dir.as_posix()
            self.query_one("#dir-repos-table", DataTable).focus()
            return
        self.dismiss((None, self.current_dir))

    def action_close_explorer(self) -> None:
        self.dismiss((None, self.current_dir))


class GlobalRulesScreen(Screen[tuple[str, str] | None]):
    """Vista global transversal (tecla 'g'): agrupa reglas repetidas en todos los repositorios."""

    BINDINGS = [
        Binding("escape", "close_screen", "Volver"),
        Binding("g", "close_screen", "Volver"),
        Binding("q", "close_screen", "Volver"),
        Binding("o", "open_selected", "Abrir en Editor"),
        Binding("c", "copy_selected", "Copiar"),
    ]

    def __init__(
        self,
        repos: list[RepoState],
        config: SecDashConfig,
        *,
        show_hidden: bool = False,
    ) -> None:
        super().__init__()
        self.repos = repos
        self.config = config
        self.show_hidden = show_hidden
        self._grouped: dict[str, list[tuple[RepoState, Finding]]] = {}
        self._current_items: dict[str, tuple[RepoState, Finding]] = {}

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static(
            " VISTA GLOBAL POR REGLA — Detecta patrones repetidos en todos tus repositorios "
            "(↑↓ selecciona regla · Enter salta al repositorio · o abre en VS Code · Esc vuelve)",
            id="global-banner",
        )
        with Vertical(id="global-body"):
            yield DataTable(id="global-rules", cursor_type="row", zebra_stripes=True)
            yield Label("Ocurrencias de la regla seleccionada:", id="global-sub-header")
            yield DataTable(id="global-findings", cursor_type="row", zebra_stripes=True)
        yield Footer()

    def on_mount(self) -> None:
        rules_tbl = self.query_one("#global-rules", DataTable)
        rules_tbl.add_columns("SEV", "Herramienta", "Regla", "Hallazgos", "Repos Afectados")

        findings_tbl = self.query_one("#global-findings", DataTable)
        findings_tbl.add_columns("Repositorio", "SEV", "Archivo", "Línea", "Título")

        buckets: dict[tuple[str, str], list[tuple[RepoState, Finding]]] = defaultdict(list)
        for rs in self.repos:
            pool = list(rs.visible_findings) + (list(rs.hidden_findings) if self.show_hidden else [])
            for f in pool:
                buckets[(f.tool, f.rule)].append((rs, f))

        sorted_groups = sorted(
            buckets.items(),
            key=lambda kv: (
                severity.rank(severity.worst(f.severity for _, f in kv[1]) or "INFO"),
                -len({rs.entry.repo_id for rs, _ in kv[1]}),
                -len(kv[1]),
                kv[0][1],
            ),
        )

        for idx, ((tool, rule), items) in enumerate(sorted_groups):
            key = f"rule-{idx}"
            self._grouped[key] = items
            worst_sev: SeverityLevel = severity.worst(f.severity for _, f in items) or "INFO"
            affected_repos = len({rs.entry.repo_id for rs, _ in items})
            rules_tbl.add_row(
                format_severity_cell(worst_sev),
                tool,
                rule,
                str(len(items)),
                str(affected_repos),
                key=key,
            )

        if sorted_groups:
            self._populate_occurrences("rule-0")
        rules_tbl.focus()

    def _populate_occurrences(self, group_key: str) -> None:
        findings_tbl = self.query_one("#global-findings", DataTable)
        findings_tbl.clear()
        self._current_items.clear()

        items = self._grouped.get(group_key, [])
        for idx, (rs, f) in enumerate(items):
            row_key = f"occ-{idx}"
            self._current_items[row_key] = (rs, f)
            is_new = f.id in set(rs.entry.new_ids)
            repo_cell = Text(rs.entry.name, style="bold")
            if is_new:
                repo_cell.append(" ★", style="bold #ff5d8f")
            findings_tbl.add_row(
                repo_cell,
                format_severity_cell(f.severity),
                f.file,
                str(f.line or "—"),
                f.title[:100],
                key=row_key,
            )

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key is None or event.row_key.value is None:
            return
        if event.data_table.id == "global-rules":
            self._populate_occurrences(str(event.row_key.value))

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        if event.row_key is None or event.row_key.value is None:
            return
        if event.data_table.id == "global-rules":
            self.query_one("#global-findings", DataTable).focus()
        elif event.data_table.id == "global-findings":
            pair = self._current_items.get(str(event.row_key.value))
            if pair is not None:
                rs, finding = pair
                self.dismiss((rs.entry.repo_id, finding.id))

    def _current_occurrence(self) -> tuple[RepoState, Finding] | None:
        tbl = self.query_one("#global-findings", DataTable)
        if tbl.row_count == 0:
            return None
        try:
            coord = tbl.cursor_coordinate
            row_key, _ = tbl.coordinate_to_cell_key(coord)
            if row_key.value is not None:
                return self._current_items.get(str(row_key.value))
        except Exception:
            return None
        return None

    def action_open_selected(self) -> None:
        pair = self._current_occurrence()
        if pair is None:
            return
        rs, finding = pair
        opened, msg, fallback = open_in_editor(Path(rs.entry.path), finding, self.config)
        if fallback:
            self.app.copy_to_clipboard(fallback)
        self.notify(msg, severity="information" if opened else "warning")

    def action_copy_selected(self) -> None:
        pair = self._current_occurrence()
        if pair is None:
            return
        rs, finding = pair
        ref = build_copy_reference(Path(rs.entry.path), finding)
        self.app.copy_to_clipboard(ref)
        self.notify(f"Copiado al portapapeles: {ref}")

    def action_close_screen(self) -> None:
        self.dismiss(None)


class ToolUpdatesModal(ModalScreen[ToolCheckReport | None]):
    """Ventana modal (tecla 'u') que muestra las versiones de contenedores, herramientas y paquetes y permite actualizarlos."""

    BINDINGS = [
        Binding("escape", "close", "Cerrar"),
        Binding("q", "close", "Cerrar"),
        Binding("u", "close", "Cerrar", show=False),
        Binding("r", "recheck", "Re-comprobar"),
        Binding("p", "pull_pending", "Actualizar imágenes"),
        Binding("P", "pull_all", "Pull completo", show=False),
    ]

    def __init__(self, config: SecDashConfig, initial_report: ToolCheckReport | None = None) -> None:
        super().__init__()
        self.config = config
        self.report: ToolCheckReport | None = initial_report
        self._busy = False

    def compose(self) -> ComposeResult:
        with Vertical(classes="modal-dialog modal-xwide"):
            yield Label("SecDash — Versiones de Herramientas y Contenedores Docker", id="tools-title", classes="modal-title")
            yield Static("Preparando verificación de herramientas…", id="tools-summary")
            yield DataTable(id="tools-table", cursor_type="row", zebra_stripes=True)
            yield RichLog(id="tools-pull-log", wrap=True, highlight=False, markup=False)
            with Horizontal(classes="modal-buttons"):
                yield Button("Re-comprobar (r)", variant="default", id="btn-tools-recheck")
                yield Button("Actualizar Docker (p)", variant="warning", id="btn-tools-pull")
                yield Button("Pull todas (P)", variant="default", id="btn-tools-pull-all")
                yield Button("Cerrar (Esc)", variant="primary", id="btn-tools-close")

    def on_mount(self) -> None:
        tbl = self.query_one("#tools-table", DataTable)
        tbl.add_columns("Tipo", "Herramienta", "Imagen / Origen", "Instalada", "Última", "Estado", "Detalle")
        tbl.focus()
        if self.report is not None:
            self._render_report(self.report)
        else:
            self.action_recheck()

    def _set_busy(self, busy: bool) -> None:
        self._busy = busy
        for btn_id in ("#btn-tools-recheck", "#btn-tools-pull", "#btn-tools-pull-all"):
            self.query_one(btn_id, Button).disabled = busy

    def _update_progress(self, step: int, total: int, label: str) -> None:
        summary = self.query_one("#tools-summary", Static)
        txt = Text()
        txt.append("⟳ Chequeando actualizaciones de herramientas… ", style="bold #4cc9f0")
        txt.append(f"[{step}/{total}] {label}", style="#e2e8f0")
        summary.update(txt)

    def _render_report(self, report: ToolCheckReport) -> None:
        self.report = report
        summary = self.query_one("#tools-summary", Static)
        headline, tone = report.summary_headline()
        tone_style = "bold #ffb703" if tone == "warn" else ("#4cc9f0" if tone == "info" else "bold #06d6a0")
        txt = Text()
        txt.append(headline + "\n", style=tone_style)
        txt.append(
            f"Comprobado: {report.checked_at_iso}  ·  "
            "[r] Re-comprobar online  ·  [p] Actualizar contenedores pendientes  ·  [P] Forzar docker pull de todos",
            style="dim #94a3b8",
        )
        summary.update(txt)

        pull_btn = self.query_one("#btn-tools-pull", Button)
        pending_cnt = len(report.pullable_images)
        pull_btn.label = f"Actualizar Docker ({pending_cnt}) (p)" if pending_cnt > 0 else "Actualizar Docker (p)"
        pull_btn.variant = "warning" if pending_cnt > 0 else "default"

        tbl = self.query_one("#tools-table", DataTable)
        tbl.clear()
        kind_labels = {
            "docker": ("DOCKER", "bold #4cc9f0"),
            "python": ("PYTHON", "bold #c77dff"),
            "host": ("HOST", "dim #94a3b8"),
        }
        for item in report.items:
            k_lbl, k_style = kind_labels.get(item.kind, (item.kind.upper(), "dim"))
            short_target = item.target if len(item.target) <= 32 else ("…" + item.target[-31:])
            short_detail = item.detail if len(item.detail) <= 50 else (item.detail[:49] + "…")
            tbl.add_row(
                Text(k_lbl, style=k_style),
                Text(item.label, style="bold"),
                short_target,
                item.local_version,
                item.latest_version,
                format_tool_status_badge(item.status),
                Text(short_detail, style="dim"),
                key=item.id,
            )

    @work(thread=True, exclusive=True, group="modal-toolcheck")
    def _run_check_worker(self) -> None:
        def _progress(step: int, total: int, label: str) -> None:
            if self.app.is_running and self.is_mounted:
                self.app.call_from_thread(self._update_progress, step, total, label)

        report = check_all_tools(self.config, on_progress=_progress, probe_containers=True)
        if self.app.is_running and self.is_mounted:
            self.app.call_from_thread(self._finish_check, report)

    def _finish_check(self, report: ToolCheckReport) -> None:
        self._set_busy(False)
        self._render_report(report)

    def _append_pull_line(self, line: str) -> None:
        log_widget = self.query_one("#tools-pull-log", RichLog)
        log_widget.add_class("-visible")
        log_widget.write(line)

    @work(thread=True, exclusive=True, group="modal-toolcheck")
    def _run_pull_worker(self, images: list[str]) -> None:
        def _on_line(text: str) -> None:
            if self.app.is_running and self.is_mounted:
                self.app.call_from_thread(self._append_pull_line, text)

        rc = pull_docker_images(images, on_line=_on_line)
        if self.app.is_running and self.is_mounted:
            self.app.call_from_thread(
                self._append_pull_line,
                "Re-verificando versiones tras actualizar contenedores…",
            )
        report = check_all_tools(
            self.config,
            on_progress=lambda s, t, lbl: (
                self.app.call_from_thread(self._update_progress, s, t, lbl)
                if (self.app.is_running and self.is_mounted)
                else None
            ),
            probe_containers=True,
        )
        if self.app.is_running and self.is_mounted:
            self.app.call_from_thread(self._finish_pull, rc, report)

    def _finish_pull(self, rc: int, report: ToolCheckReport) -> None:
        self._set_busy(False)
        self._render_report(report)
        if rc == 0:
            self.notify("Contenedores Docker actualizados y verificados.")
        else:
            self.notify("Algunas imágenes no pudieron actualizarse; revisa el registro inferior.", severity="warning")

    def action_recheck(self) -> None:
        if self._busy:
            return
        self._set_busy(True)
        self._update_progress(0, 1, "Iniciando…")
        self._run_check_worker()

    def action_pull_pending(self) -> None:
        if self._busy:
            return
        if self.report is None:
            self.action_recheck()
            return
        if not self.report.docker_daemon_running:
            self.notify("El daemon de Docker no está activo.", severity="warning")
            return
        targets = self.report.pullable_images
        if not targets:
            self.notify("Todas las imágenes Docker configuradas ya están en su último digest. Usa 'P' para forzar pull.")
            return
        self._set_busy(True)
        log_widget = self.query_one("#tools-pull-log", RichLog)
        log_widget.clear()
        log_widget.add_class("-visible")
        self._run_pull_worker(targets)

    def action_pull_all(self) -> None:
        if self._busy:
            return
        if self.report is not None and not self.report.docker_daemon_running:
            self.notify("El daemon de Docker no está activo.", severity="warning")
            return
        all_imgs: list[str] = []
        source_items: Sequence[ToolVersionItem] = self.report.docker_items if self.report else ()
        for it in source_items:
            if it.target not in all_imgs:
                all_imgs.append(it.target)
        if not all_imgs:
            all_imgs = list(dict.fromkeys(self.config.docker_images.values()))
        self._set_busy(True)
        log_widget = self.query_one("#tools-pull-log", RichLog)
        log_widget.clear()
        log_widget.add_class("-visible")
        self._run_pull_worker(all_imgs)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-tools-recheck":
            self.action_recheck()
        elif event.button.id == "btn-tools-pull":
            self.action_pull_pending()
        elif event.button.id == "btn-tools-pull-all":
            self.action_pull_all()
        elif event.button.id == "btn-tools-close":
            self.action_close()

    def action_close(self) -> None:
        if self._busy:
            self.notify("Espera a que termine la operación actual antes de cerrar.", severity="warning")
            return
        self.dismiss(self.report)


class HelpModal(ModalScreen[None]):
    """Guía rápida (tecla '?') de atajos de teclado y sintaxis de búsqueda."""

    BINDINGS = [
        Binding("escape", "close", "Cerrar"),
        Binding("question_mark", "close", "Cerrar"),
        Binding("q", "close", "Cerrar"),
    ]

    def compose(self) -> ComposeResult:
        help_text = (
            "[bold #4cc9f0]ATAJOS DE TECLADO (PANTALLA PRINCIPAL)[/bold #4cc9f0]\n"
            "  [bold]↑ / ↓[/bold]       Navegar repositorios o hallazgos\n"
            "  [bold]Tab[/bold]         Cambiar entre lista de repositorios y pestañas\n"
            "  [bold]d[/bold]           Abrir Explorador de Directorios (ver repos analizados/pendientes y escanear)\n"
            "  [bold]/[/bold]           Mostrar buscador instantáneo (Esc limpia y oculta)\n"
            "  [bold]n[/bold]           Alternar vista 'Solo hallazgos nuevos desde ayer'\n"
            "  [bold]h[/bold]           Mostrar u ocultar hallazgos marcados en Triage\n"
            "  [bold]g[/bold]           Abrir Vista Global transversal agrupada por regla\n"
            "  [bold]o[/bold]           Abrir archivo y línea exacta en VS Code / editor\n"
            "  [bold]c[/bold]           Copiar `archivo:línea` o comando `git show` al portapapeles\n"
            "  [bold]f[/bold]           Clasificar hallazgo en Triage (falso positivo / aceptado)\n"
            "  [bold]r[/bold]           Re-escanear en vivo el repositorio seleccionado (completo o por herramientas)\n"
            "  [bold]u[/bold]           Ver estado de versiones y actualizar contenedores Docker de herramientas\n"
            "  [bold]t[/bold]           Cambiar tema de color de la terminal en vivo\n"
            "  [bold]R[/bold]           Recargar estado desde disco manualmente\n"
            "  [bold]q[/bold]           Salir de SecDash\n\n"
            "[bold #4cc9f0]EXPLORADOR DE DIRECTORIOS (d)[/bold #4cc9f0]\n"
            "  [bold]Espacio[/bold]     Marcar / desmarcar repositorios para escaneo en lote\n"
            "  [bold]r[/bold]           Escanear repositorios marcados (o el seleccionado actual)\n"
            "  [bold]p / a[/bold]       Escanear solo los no analizados (`p`) o todos los del directorio (`a`)\n"
            "  [bold]u / l[/bold]       Subir al directorio padre (`u`) o editar la ruta manualmente (`l`)\n"
            "  [bold]Enter[/bold]       Saltar al repositorio en el dashboard (si fue analizado) o escanearlo\n\n"
            "[bold #4cc9f0]SINTAXIS DEL FILTRO (/)[/bold #4cc9f0]\n"
            "  [bold]sev:high[/bold] · [bold]sev:>=medium[/bold] · [bold]sev:crit,high[/bold]   Filtrar por severidad\n"
            "  [bold]tool:semgrep[/bold] · [bold]tool:trivy,osv,hadolint,composer,npm[/bold] Filtrar por herramienta\n"
            "  [bold]scope:history[/bold] · [bold]scope:worktree[/bold]            Filtrar por ámbito\n"
            "  [bold]file:src/auth[/bold] · [bold]rule:cve-2026[/bold] · [bold]rule:ghsa-[/bold] Filtrar por ruta, regla o alias\n"
            "  [bold]is:new[/bold] · [bold]is:fp[/bold] · [bold]is:accepted[/bold]              Filtrar por estado\n"
            "  [bold]texto libre[/bold]                               Busca en regla, archivo, paquete y título"
        )
        with Vertical(classes="modal-dialog modal-wide"):
            yield Label("SecDash — Guía Rápida de Comandos", classes="modal-title")
            yield Static(Text.from_markup(help_text), id="help-content")
            with Horizontal(classes="modal-buttons"):
                yield Button("Cerrar (Esc)", variant="primary", id="btn-close-help")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "btn-close-help":
            self.dismiss(None)

    def action_close(self) -> None:
        self.dismiss(None)
