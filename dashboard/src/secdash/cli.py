"""Interfaz de línea de comandos (`secdash`): subcomandos tui, collect, status, tools, init y web."""

from __future__ import annotations

import argparse
import json
import shutil
import sys
from collections.abc import Sequence
from pathlib import Path

from secdash import severity
from secdash.collect import collect_run
from secdash.config import find_project_root, get_secdash_home, load_config
from secdash.state import load_current_state
from secdash.toolcheck import check_all_tools, load_last_tool_report, pull_docker_images


def build_parser() -> argparse.ArgumentParser:
    """Construye el parser de argumentos principal de SecDash."""
    parser = argparse.ArgumentParser(
        prog="secdash",
        description="SecDash — Dashboard TUI y motor de indexación para escaneos diarios de seguridad",
    )
    subparsers = parser.add_subparsers(dest="command")

    subparsers.add_parser("tui", help="Abre el dashboard interactivo en la terminal (acción por defecto)")

    collect_parser = subparsers.add_parser("collect", help="Indexa una ejecución y calcula diferencias diarias")
    collect_parser.add_argument("--run", required=True, dest="run_id", help="Identificador de la corrida (run_id)")
    collect_parser.add_argument(
        "--kind",
        choices=("full", "partial"),
        default="full",
        help="Tipo de ejecución: completa diaria (full) o de un único repo (partial)",
    )

    status_parser = subparsers.add_parser("status", help="Muestra resumen rápido en consola con Rich")
    status_parser.add_argument("--json", action="store_true", help="Imprime salida estructurada en JSON")
    status_parser.add_argument(
        "--check-tools",
        action="store_true",
        help="Comprueba en vivo si hay actualizaciones de herramientas y contenedores Docker",
    )

    tools_parser = subparsers.add_parser(
        "tools",
        help="Comprueba si las herramientas, contenedores Docker y dependencias están en su última versión",
    )
    tools_parser.add_argument("--json", action="store_true", help="Imprime el informe de versiones en JSON")
    tools_parser.add_argument(
        "--pull",
        action="store_true",
        help="Actualiza con 'docker pull' los contenedores desactualizados o no descargados",
    )
    tools_parser.add_argument(
        "--pull-all",
        action="store_true",
        help="Fuerza 'docker pull' sobre todas las imágenes Docker configuradas",
    )

    init_parser = subparsers.add_parser("init", help="Inicializa ~/.secdash/config y ~/.secdash/scanignore")
    init_parser.add_argument("--force", action="store_true", help="Sobrescribe archivos existentes")

    web_parser = subparsers.add_parser("web", help="Sirve la TUI en el navegador mediante textual-serve")
    web_parser.add_argument("--host", default="127.0.0.1", help="Host local (por defecto: 127.0.0.1)")
    web_parser.add_argument("--port", type=int, default=8080, help="Puerto local (por defecto: 8080)")

    return parser


def _cmd_init(home: Path, force: bool) -> int:
    from rich.console import Console
    from rich.panel import Panel

    console = Console()
    project_root = find_project_root()
    templates_dir = project_root / "config"
    home.mkdir(parents=True, exist_ok=True)
    (home / "runs").mkdir(parents=True, exist_ok=True)

    pairs = [
        (templates_dir / "config.example", home / "config"),
        (templates_dir / "scanignore.example", home / "scanignore"),
    ]
    for src, dst in pairs:
        if dst.exists() and not force:
            console.print(f"[dim]• Ya existe:[/dim] {dst} [dim](usa --force para sobrescribir)[/dim]")
            continue
        if not src.is_file():
            console.print(f"[bold red]ERROR:[/bold red] No se encontró la plantilla {src}", file=sys.stderr)
            return 2
        shutil.copyfile(src, dst)
        console.print(f"[bold #06d6a0]✔ Creado:[/bold #06d6a0] {dst}")

    console.print(
        Panel.fit(
            f"Directorio de datos listo en [bold #4cc9f0]{home}[/bold #4cc9f0]\n"
            "1. Ajusta [bold]SCAN_ROOTS[/bold] en tu archivo config.\n"
            "2. Prueba la detección con: [bold]bash bin/run-all.sh --dry-run[/bold]",
            title="SecDash Init",
            border_style="#00b4d8",
        )
    )
    return 0


def _cmd_status(home: Path, as_json: bool, *, check_tools: bool = False) -> int:
    snapshot = load_current_state(home)
    cfg = load_config(home)
    tools_info = check_all_tools(cfg).to_dict() if check_tools else load_last_tool_report(home)

    if as_json:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        payload = {
            "has_data": snapshot.base_run is not None,
            "run_id": snapshot.base_run.run_id if snapshot.base_run else None,
            "latest_run_id": snapshot.latest_run_id,
            "scan_in_progress": snapshot.scan_in_progress,
            "tool_updates": tools_info,
            "totals": {
                "repos": snapshot.totals.repos,
                "scanned": snapshot.totals.scanned,
                "with_findings": snapshot.totals.with_findings,
                "failed": snapshot.totals.failed,
                "findings": snapshot.totals.findings,
                "new": snapshot.totals.new,
                "fixed": snapshot.totals.fixed,
                "by_severity": snapshot.by_severity,
            },
            "repos": [
                {
                    "repo_id": rs.entry.repo_id,
                    "name": rs.entry.name,
                    "path": rs.entry.path,
                    "status": rs.entry.status,
                    "branch": rs.entry.branch,
                    "commit": rs.entry.commit,
                    "dirty": rs.entry.dirty,
                    "branch_changed": rs.entry.branch_changed,
                    "visible_findings": len(rs.visible_findings),
                    "hidden_findings": len(rs.hidden_findings),
                    "new": sum(1 for f in rs.visible_findings if f.id in set(rs.entry.new_ids)),
                    "fixed": len(rs.entry.fixed),
                }
                for rs in snapshot.repos
            ],
        }
        print(json.dumps(payload, indent=2, ensure_ascii=False))
        return 0

    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.text import Text

    console = Console()
    if snapshot.base_run is None:
        msg = "Aún no hay ejecuciones registradas en " + str(home / "runs")
        if snapshot.scan_in_progress:
            msg += "\n[bold #ffb703]⟳ Hay un escaneo en curso actualmente.[/bold #ffb703]"
        console.print(Panel(msg, title="SecDash Status", border_style="#00b4d8"))
        return 0

    lock_badge = " · [bold #ffb703]⟳ ESCANEO EN CURSO[/bold #ffb703]" if snapshot.scan_in_progress else ""
    header_line = (
        f"[bold #4cc9f0]Corrida base:[/bold #4cc9f0] {snapshot.base_run.run_id} "
        f"({snapshot.base_run.kind}){lock_badge}\n"
        f"[bold]{snapshot.totals.repos}[/bold] repos · "
        f"[bold #ffb703]{snapshot.totals.with_findings}[/bold #ffb703] con hallazgos · "
        f"[bold]{snapshot.totals.findings}[/bold] activos · "
        f"[bold #ff5d8f]+{snapshot.totals.new} nuevos[/bold #ff5d8f] · "
        f"[bold #06d6a0]-{snapshot.totals.fixed} corregidos[/bold #06d6a0]"
    )
    if snapshot.totals.failed:
        header_line += f" · [bold #ef476f]{snapshot.totals.failed} con fallo/timeout[/bold #ef476f]"
    if tools_info and tools_info.get("headline"):
        t_tone = tools_info.get("tone")
        t_color = "#ffb703" if t_tone == "warn" else ("#4cc9f0" if t_tone == "info" else "#06d6a0")
        header_line += f"\n[{t_color}]{tools_info['headline']}[/{t_color}]"

    table = Table(box=None, pad_edge=False, show_header=True, header_style="bold #4cc9f0")
    table.add_column("", width=2)
    table.add_column("Repositorio", style="bold")
    table.add_column("Rama")
    table.add_column("Estado")
    table.add_column("CRIT", justify="right")
    table.add_column("HIGH", justify="right")
    table.add_column("MED", justify="right")
    table.add_column("LOW", justify="right")
    table.add_column("Total", justify="right")
    table.add_column("Nuevos", justify="right")

    for rs in snapshot.repos:
        st = rs.entry.status
        if st == "ok":
            icon_key = "ok_findings" if rs.visible_findings else "ok_clean"
        else:
            icon_key = st if st in severity.REPO_STATUS_STYLE else "failed"
        icon_char, icon_style = severity.REPO_STATUS_STYLE[icon_key]

        sev_counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in rs.visible_findings:
            sev_counts[f.severity] += 1

        new_set = set(rs.entry.new_ids)
        vis_new = sum(1 for f in rs.visible_findings if f.id in new_set)

        branch_label = rs.entry.branch or "—"
        if rs.entry.branch_changed:
            branch_label = f"⚠ {branch_label}"
        if rs.entry.dirty:
            branch_label = f"{branch_label} *"

        def _fmt_sev(lvl: severity.SeverityLevel, count: int) -> Text:
            return Text(str(count), style=severity.STYLE[lvl]) if count > 0 else Text("·", style="dim")

        new_cell = Text(f"+{vis_new}", style="bold #ff5d8f") if vis_new > 0 else Text("·", style="dim")
        if rs.entry.first_scan and st in ("ok", "partial"):
            new_cell = Text("1er", style="italic #4cc9f0")

        table.add_row(
            Text(icon_char, style=icon_style),
            rs.entry.name,
            branch_label,
            st,
            _fmt_sev("CRITICAL", sev_counts["CRITICAL"]),
            _fmt_sev("HIGH", sev_counts["HIGH"]),
            _fmt_sev("MEDIUM", sev_counts["MEDIUM"]),
            _fmt_sev("LOW", sev_counts["LOW"]),
            str(len(rs.visible_findings)),
            new_cell,
        )

    console.print(Panel(header_line, title="SecDash — Security Overview", border_style="#00b4d8"))
    console.print(table)
    return 0


def _cmd_tools(home: Path, *, as_json: bool, do_pull: bool, pull_all: bool) -> int:
    cfg = load_config(home)
    if as_json and not (do_pull or pull_all):
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        report = check_all_tools(cfg, probe_containers=True)
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
        return 0

    from rich.console import Console
    from rich.panel import Panel
    from rich.status import Status
    from rich.table import Table
    from rich.text import Text

    from secdash.tui.widgets import format_tool_status_badge

    console = Console()
    with Status("[bold #4cc9f0]Chequeando actualizaciones de herramientas…[/bold #4cc9f0]", console=console) as st:
        report = check_all_tools(
            cfg,
            on_progress=lambda step, tot, lbl: st.update(
                f"[bold #4cc9f0]Chequeando actualizaciones de herramientas ({step}/{tot}: {lbl})…[/bold #4cc9f0]"
            ),
            probe_containers=True,
        )

    pull_rc = 0
    if do_pull or pull_all:
        targets = (
            list(dict.fromkeys(it.target for it in report.docker_items))
            if pull_all
            else report.pullable_images
        )
        if targets:
            console.print(f"[bold #ffb703]Actualizando {len(targets)} imagen(es) Docker…[/bold #ffb703]")
            pull_rc = pull_docker_images(targets, on_line=lambda line: console.print(f"  [dim]{line}[/dim]"))
            report = check_all_tools(cfg, probe_containers=True)
        elif not as_json:
            console.print("[bold #06d6a0]✔ Todas las imágenes Docker ya están sincronizadas con el registro.[/bold #06d6a0]")

    if as_json:
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False))
        return pull_rc

    headline, tone = report.summary_headline()
    border = "#ffb703" if tone == "warn" else ("#4cc9f0" if tone == "info" else "#06d6a0")
    console.print(
        Panel(
            f"[bold]{headline}[/bold]\n[dim]Comprobado: {report.checked_at_iso}[/dim]",
            title="SecDash — Estado de Herramientas y Contenedores",
            border_style=border,
        )
    )

    table = Table(box=None, pad_edge=False, show_header=True, header_style="bold #4cc9f0")
    table.add_column("Tipo", width=8)
    table.add_column("Herramienta", style="bold")
    table.add_column("Imagen / Origen")
    table.add_column("Instalada")
    table.add_column("Última")
    table.add_column("Estado")
    table.add_column("Detalle")

    kind_styles = {"docker": "bold #4cc9f0", "python": "bold #c77dff", "host": "dim"}
    for it in report.items:
        table.add_row(
            Text(it.kind.upper(), style=kind_styles.get(it.kind, "dim")),
            it.label,
            it.target,
            it.local_version,
            it.latest_version,
            format_tool_status_badge(it.status),
            Text(it.detail, style="dim"),
        )
    console.print(table)
    return pull_rc


def _cmd_web(host: str, port: int) -> int:
    try:
        from textual_serve.server import Server  # type: ignore[import-not-found]
    except ImportError:
        print(
            "ERROR: 'textual-serve' no está instalado. Instálalo con:\n"
            "  uv sync --project ./dashboard --extra web",
            file=sys.stderr,
        )
        return 2

    cmd = f'"{sys.executable}" -m secdash tui'
    server = Server(cmd, host=host, port=port, title="SecDash — Security Dashboard")
    server.serve()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Punto de entrada principal de `secdash`."""
    parser = build_parser()
    args = parser.parse_args(argv)
    command = args.command or "tui"
    home = get_secdash_home()

    if command == "collect":
        if hasattr(sys.stdout, "reconfigure"):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        if hasattr(sys.stderr, "reconfigure"):
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        try:
            _, summary_line = collect_run(home, args.run_id, kind=args.kind)
        except Exception as exc:
            print(f"ERROR en collect: {exc}", file=sys.stderr)
            return 1
        print(summary_line)
        return 0

    if command == "init":
        return _cmd_init(home, force=bool(args.force))

    if command == "status":
        return _cmd_status(home, as_json=bool(args.json), check_tools=bool(args.check_tools))

    if command == "tools":
        return _cmd_tools(
            home,
            as_json=bool(args.json),
            do_pull=bool(args.pull),
            pull_all=bool(args.pull_all),
        )

    if command == "web":
        return _cmd_web(host=args.host, port=args.port)

    # Por defecto: abrir la TUI
    from secdash.tui.app import SecDashApp

    app = SecDashApp(secdash_home=home)
    app.run()
    return 0
