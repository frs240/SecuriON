"""SecuriON CLI (Typer). Command handlers delegate; they do not scan."""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from securion import __version__, engines
from securion import interactive as wizard
from securion.comparison import compare_scans
from securion.comparison import render_text as render_comparison_text
from securion.core.config import load_config, validate_config_file
from securion.core.exit_codes import ExitCode
from securion.core.logging import configure_logging
from securion.core.scope import Scope
from securion.engines.registry import SetupRegistry
from securion.interactive import MENU_ENTRIES, render_menu
from securion.main_help import ROOT_HELP
from securion.models import ToolRunStatus
from securion.reporting.pdf import PdfUnavailable
from securion.services import code_scan as code_scan_service
from securion.services import demo, doctor, reports
from securion.services import mobile_scan as mobile_scan_service
from securion.services import web_scan as web_scan_service
from securion.terminal import (
    banner,
    configure_typer_boxes,
    make_console,
    status_text,
    supports_unicode,
    table_box,
)

app = typer.Typer(
    name="securion",
    help=ROOT_HELP,
    add_completion=False,
    no_args_is_help=False,
    rich_markup_mode="rich",
)
config_app = typer.Typer(help="Configuration utilities.", no_args_is_help=True)
scope_app = typer.Typer(help="Authorization scope utilities.", no_args_is_help=True)
scan_app = typer.Typer(help="Scan history.", no_args_is_help=True)
report_app = typer.Typer(help="Report viewing and export.", no_args_is_help=True)
web_app = typer.Typer(help="Web application assessment.", no_args_is_help=True)
api_app = typer.Typer(help="API assessment.", no_args_is_help=True)
code_app = typer.Typer(help="Source-code assessment.", no_args_is_help=True)
mobile_app = typer.Typer(help="Mobile (Android) assessment.", no_args_is_help=True)
engines_app = typer.Typer(help="External engine detection.", no_args_is_help=True)

for name, sub in (
    ("config", config_app),
    ("scope", scope_app),
    ("scan", scan_app),
    ("report", report_app),
    ("web", web_app),
    ("api", api_app),
    ("code", code_app),
    ("mobile", mobile_app),
    ("engines", engines_app),
):
    app.add_typer(sub, name=name)


@dataclass
class Session:
    """Presentation options resolved from the global flags."""

    no_color: bool = False
    quiet: bool = False
    verbose: bool = False
    no_banner: bool = False
    json_output: bool = False

    console: Console = None  # type: ignore[assignment]

    def show_banner_for(self, format: str) -> bool:
        """The wordmark is decoration: suppress it for machine output and quiet runs."""
        return not (self.no_banner or self.quiet or format == "json")


#: Populated by the root callback. Command bodies resolve `console` as a module
#: global at call time, so a `--no-color` run picks up the console rebuilt for
#: that invocation rather than the one imported at start-up.
SESSION = Session()
console = make_console(no_color=True, stream=sys.stdout)
SESSION.console = console


def _refresh_console() -> None:
    global console
    unicode_ok = supports_unicode(sys.stdout)
    configure_typer_boxes(unicode_ok=unicode_ok)
    console = make_console(no_color=SESSION.no_color, stream=sys.stdout)
    SESSION.console = console


# Apply once at import so `--help` is correct even before the callback runs.
_refresh_console()


DataDirOpt = Annotated[
    Path | None,
    typer.Option("--data-dir", help="Override the SecuriON data directory."),
]
FormatOpt = Annotated[
    str,
    typer.Option("--format", help="Output format: table (default) or json."),
]


def _data_dir(override: Path | None) -> Path:
    if override is not None:
        return override.expanduser().resolve()
    return load_config().data_dir


def _print_banner(format: str = "table") -> None:
    """Show the wordmark when the terminal can hold it and the user wants it."""
    if not SESSION.show_banner_for(format):
        return
    width = console.width or 80
    console.print(banner(__version__, width=width), style="brand", highlight=False)
    console.print()


def _version_callback(value: bool) -> None:
    if value:
        # Straight to stdout: --version output is parsed by installers and CI.
        sys.stdout.write(f"securion {__version__}\n")
        raise typer.Exit(ExitCode.OK)


@app.callback(invoke_without_command=True)
def root(
    ctx: typer.Context,
    version: Annotated[
        bool,
        typer.Option(
            "--version", "-V", callback=_version_callback, is_eager=True, help="Show version."
        ),
    ] = False,
    no_color: Annotated[
        bool, typer.Option("--no-color", help="Disable colour and animation.")
    ] = False,
    quiet: Annotated[
        bool, typer.Option("--quiet", "-q", help="Suppress the wordmark and decorative output.")
    ] = False,
    verbose: Annotated[
        bool, typer.Option("--verbose", "-v", help="Show additional diagnostic detail.")
    ] = False,
    no_banner: Annotated[bool, typer.Option("--no-banner", help="Suppress the wordmark.")] = False,
) -> None:
    """SecuriON - unified web & Android application security assessment CLI."""
    SESSION.no_color = no_color
    SESSION.quiet = quiet
    SESSION.verbose = verbose
    SESSION.no_banner = no_banner
    _refresh_console()

    configure_logging(level="DEBUG" if verbose else "INFO")

    if ctx.invoked_subcommand is not None:
        return

    if not sys.stdin.isatty() or not sys.stdout.isatty():
        # Non-interactive: never prompt, never hang a pipeline (CLI_UX_SPEC section 11).
        console.print(ctx.get_help())
        raise typer.Exit(ExitCode.OK)

    _run_interactive()


def _run_interactive() -> None:
    """The guided path. Every branch calls the same service as its direct command.

    A wizard that built its own scan would be a second implementation of the scope
    gate, and the first thing to drift. So each choice collects arguments and then
    reuses the command's own service, with the command's own validation, and the same
    exit code on the way out.
    """
    _print_banner()
    while True:
        console.print()
        console.print(render_menu())
        try:
            entry = wizard.choose_entry(pick=wizard.arrow_picker)
        except (KeyboardInterrupt, EOFError):
            console.print("\nCancelled.")
            raise typer.Exit(ExitCode.CANCELLED) from None

        if entry is None:
            # Either the user cancelled the prompt or typed something unrecognised.
            # Both put the menu back rather than exiting the session.
            console.print("[dim]Not a choice. Enter 1, 2 or 0.[/dim]")
            continue
        if entry.key == "0":
            raise typer.Exit(ExitCode.OK)

        console.print()
        code = _wizard_web() if entry.key == "1" else _wizard_mobile()
        # Back to the menu rather than exiting: a guided session is a session, and
        # `0` is how the user leaves it.
        if code is not None:
            console.print(f"[dim]Finished. Exit code: {int(code)}.[/dim]")


def _wizard_web() -> ExitCode | None:
    """Guide a web assessment. Returns the scan's exit code, or None if it did not run."""
    from securion.services import web_scan as web_scan_service

    resolved_data_dir = _data_dir(None)
    plan = wizard.plan_web(
        ask=typer.prompt,
        confirm=typer.confirm,
        data_dir=resolved_data_dir,
    )
    if plan is None:
        return None
    try:
        result, _report_dir, audit_log = web_scan_service.execute(plan, resolved_data_dir)
    except web_scan_service.WebScanError as exc:
        console.print(str(exc))
        return ExitCode.INVALID_INPUT
    except KeyboardInterrupt:
        console.print("Cancelled. Partial results, if any, were saved.")
        return ExitCode.CANCELLED

    stored = reports.load(resolved_data_dir, result.scan.scan_id)
    if stored is not None:
        reports.render_summary(console, stored)
        if audit_log:
            console.print()
            console.print(f"Requests made: {len(audit_log)}", style="dim")
    return _scan_exit_code(result)


def _wizard_mobile() -> ExitCode | None:
    """Guide an Android assessment: an APK, or a source tree."""
    from securion.services import mobile_scan as mobile_scan_service

    choice = wizard.plan_mobile(ask=typer.prompt)
    if choice is None:
        return None

    resolved_data_dir = _data_dir(None)
    try:
        if choice.mode == "apk":
            options = mobile_scan_service.MobileScanOptions(apk=choice.path)
            result, _report_dir = mobile_scan_service.execute(options, resolved_data_dir)
        else:
            source_options = mobile_scan_service.MobileSourceOptions(path=choice.path)
            result, _report_dir = mobile_scan_service.execute_source(
                source_options, resolved_data_dir
            )
    except mobile_scan_service.MobileScanError as exc:
        console.print(str(exc))
        return ExitCode.INVALID_INPUT
    except KeyboardInterrupt:
        console.print("Cancelled.")
        return ExitCode.CANCELLED

    stored = reports.load(resolved_data_dir, result.scan.scan_id)
    if stored is not None:
        reports.render_summary(console, stored)
    return _scan_exit_code(result)


# -- doctor -----------------------------------------------------------------


@app.command(
    name="doctor", help="Report environment, configuration, database and adapter availability."
)
def doctor_cmd(
    data_dir: DataDirOpt = None,
    config_file: Annotated[
        Path | None, typer.Option("--config", help="Configuration file.")
    ] = None,
    format: FormatOpt = "table",
) -> None:
    report = doctor.collect(_data_dir(data_dir), config_file)
    if format == "json":
        console.print_json(json.dumps(report.to_dict()))
    else:
        _print_banner(format)
        doctor.render(console, report)
    raise typer.Exit(ExitCode.OK)


# -- config -----------------------------------------------------------------


@config_app.command("validate")
def config_validate(
    file: Annotated[Path, typer.Option("--file", "-f", help="Configuration file to validate.")],
) -> None:
    """Validate a SecuriON configuration file."""
    valid, message = validate_config_file(file)
    console.print(message)
    if not valid:
        raise typer.Exit(ExitCode.INVALID_INPUT)
    raise typer.Exit(ExitCode.OK)


# -- scope ------------------------------------------------------------------


@scope_app.command("validate")
def scope_validate(
    file: Annotated[Path, typer.Option("--file", "-f", help="Scope file to validate.")],
    format: FormatOpt = "table",
) -> None:
    """Validate an authorization scope file."""
    try:
        scope = Scope.from_file(file)
    except ValueError as exc:
        console.print(f"{file}: {exc}")
        raise typer.Exit(ExitCode.INVALID_INPUT) from None

    if format == "json":
        console.print_json(scope.model_dump_json())
    else:
        from securion.core.scope import PolicyGate

        gate = PolicyGate(scope)
        console.print(f"{file}: scope is valid")
        console.print_json(json.dumps(gate.describe()))
    raise typer.Exit(ExitCode.OK)


# -- scan history -----------------------------------------------------------


@scan_app.command("list")
def scan_list(
    data_dir: DataDirOpt = None,
    limit: Annotated[int, typer.Option("--limit", help="Maximum rows.")] = 50,
    format: FormatOpt = "table",
) -> None:
    """List persisted scans."""
    scans = reports.list_scans(_data_dir(data_dir), limit=limit)
    if format == "json":
        console.print_json(
            json.dumps(
                [
                    {
                        "scan_id": s.scan_id,
                        "created_at": s.created_at.isoformat(),
                        "target_type": s.target_type.value,
                        "target_display": s.target_display,
                        "profile": s.profile,
                        "status": s.status.value,
                    }
                    for s in scans
                ]
            )
        )
    else:
        _print_banner(format)
        reports.render_scan_table(console, scans)
    raise typer.Exit(ExitCode.OK)


# -- reports ----------------------------------------------------------------


@report_app.command("show")
def report_show(
    scan_id: Annotated[str, typer.Argument(help="Scan identifier.")],
    data_dir: DataDirOpt = None,
) -> None:
    """Show the terminal summary for a stored scan."""
    result = reports.load(_data_dir(data_dir), scan_id)
    if result is None:
        console.print(f"No scan found with id {scan_id!r}.")
        raise typer.Exit(ExitCode.INVALID_INPUT)
    _print_banner()
    reports.render_summary(console, result)
    raise typer.Exit(ExitCode.FINDINGS if result.findings else ExitCode.OK)


@report_app.command("export")
def report_export(
    scan_id: Annotated[str, typer.Argument(help="Scan identifier.")],
    format: Annotated[str, typer.Option("--format", help="html, json, sarif or pdf.")] = "html",
    out: Annotated[Path | None, typer.Option("--out", help="Destination directory.")] = None,
    data_dir: DataDirOpt = None,
) -> None:
    """Export a stored scan. Never re-runs the scan."""
    result = reports.load(_data_dir(data_dir), scan_id)
    if result is None:
        console.print(f"No scan found with id {scan_id!r}.")
        raise typer.Exit(ExitCode.INVALID_INPUT)

    try:
        written = reports.export(result, format, out)
    except PdfUnavailable as exc:
        # An optional extra, not a broken build: say how to enable it. The install hint
        # contains `[pdf]`, which Rich would read as markup and drop, so it is escaped.
        console.print(str(exc).replace("[", r"\["))
        raise typer.Exit(ExitCode.MISSING_DEPENDENCY) from None
    except ValueError as exc:
        console.print(str(exc))
        raise typer.Exit(ExitCode.INVALID_INPUT) from None

    console.print(f"Wrote {written}")
    raise typer.Exit(ExitCode.FINDINGS if result.findings else ExitCode.OK)


@report_app.command("compare")
def report_compare(
    baseline_id: Annotated[str, typer.Argument(help="Earlier scan id.")],
    current_id: Annotated[str, typer.Argument(help="Later scan id.")],
    format: Annotated[str, typer.Option("--format", help="table (default) or json.")] = "table",
    out: Annotated[
        Path | None, typer.Option("--out", help="Directory to write comparison.json into.")
    ] = None,
    data_dir: DataDirOpt = None,
) -> None:
    """Compare two stored scans. Neither is re-run.

    Exits ``1`` when something is new since the baseline, so the command can gate a
    pipeline; ``0`` when the delta adds nothing.
    """
    directory = _data_dir(data_dir)
    baseline = reports.load(directory, baseline_id)
    current = reports.load(directory, current_id)
    missing = [
        scan_id
        for scan_id, result in ((baseline_id, baseline), (current_id, current))
        if result is None
    ]
    if missing:
        console.print(f"No scan found with id {missing[0]!r}.")
        raise typer.Exit(ExitCode.INVALID_INPUT)

    assert baseline is not None and current is not None  # narrowed by the check above
    try:
        delta = compare_scans(
            (baseline.scan, baseline.findings),
            (current.scan, current.findings),
            incomplete_adapters=_incomplete_adapters(baseline, current),
        )
    except ValueError as exc:
        console.print(str(exc))
        raise typer.Exit(ExitCode.INVALID_INPUT) from None

    if format == "json":
        console.print_json(json.dumps(delta.to_dict()))
    elif format == "table":
        console.print(render_comparison_text(delta))
    else:
        console.print(f"unknown format {format!r}; choose table or json.")
        raise typer.Exit(ExitCode.INVALID_INPUT)

    if out is not None:
        destination = out.expanduser().resolve()
        destination.mkdir(parents=True, exist_ok=True)
        written = destination / "comparison.json"
        written.write_text(json.dumps(delta.to_dict(), indent=2), encoding="utf-8")
        console.print(f"Wrote {written}")

    raise typer.Exit(ExitCode.FINDINGS if delta.exit_code_findings() else ExitCode.OK)


def _incomplete_adapters(*results: reports.ScanResult) -> list[str]:
    """Engines that did not complete successfully in any compared scan.

    Their findings are absent or incomplete in the delta, so an unchanged issue can
    look resolved. Naming the engine and its status keeps that from being discovered
    the hard way. ``partial`` is included: a partly-finished run has findings missing
    too, and calling it "did not run" would be the wrong warning.
    """
    incomplete = {
        f"{run.adapter_id} ({run.status.value})"
        for result in results
        for run in result.tool_runs
        if run.status != ToolRunStatus.SUCCESS
    }
    return sorted(incomplete)


@report_app.command("demo")
def report_demo(data_dir: DataDirOpt = None) -> None:
    """Persist an empty demo scan and export its reports.

    This records a scan with no checks executed. It performs no assessment and
    produces no findings.
    """
    result = demo.create(_data_dir(data_dir))
    console.print(result.scan.scan_id)
    raise typer.Exit(ExitCode.OK)


# -- engines (V2.1) ---------------------------------------------------------


def _detections(data_dir: Path | None = None) -> list[engines.Detection]:
    """Detect every engine, using the setup registry only as a hint.

    The registry is advisory (V2.1 section 6): a recorded path is tried first and falls
    back to PATH, because the user may have moved or removed the tool.
    """
    registry = SetupRegistry(data_dir or _data_dir(None))
    hints = registry.hints()
    return [
        engines.detect(definition, registered_path=hints.get(definition.engine_id))
        for definition in engines.ENGINES
    ]


def _remember_detections(data_dir: Path, detections: list[engines.Detection]) -> None:
    """Cache what was found, so the next run looks in the right place first.

    Only a path is recorded for a usable engine; a missing one is recorded without a
    path so `detect` keeps searching PATH rather than trusting a stale hint.
    """
    from datetime import UTC, datetime

    registry = SetupRegistry(data_dir)
    stamp = datetime.now(UTC).isoformat()
    for detection in detections:
        definition = engines.ENGINES_BY_ID[detection.engine_id]
        fields: dict[str, object] = {
            "method": definition.install_method.value,
            "source": definition.official_source,
            "checked_at": stamp,
            "verified": detection.status is engines.EngineStatus.AVAILABLE,
        }
        if detection.path:
            fields["path"] = detection.path
        if detection.version:
            fields["version"] = detection.version
        registry.record(detection.engine_id, **fields)


def _render_detections(detections: list[engines.Detection], *, verbose: bool = False) -> None:
    console.print("[bold]Engines[/bold]")
    for detection in detections:
        definition = engines.ENGINES_BY_ID[detection.engine_id]
        kind = "scanner" if definition.is_scanner else "bridge (not a scanner)"
        console.print(
            f"  {detection.engine_id:12}  {definition.display_name:26}  "
            f"{detection.status.value:20}  {kind}"
        )
        if detection.version:
            console.print(f"  {'':12}  version {detection.version} at {detection.path}")
        elif detection.detail:
            console.print(f"  {'':12}  {detection.detail}")
        if verbose and definition.notes:
            console.print(f"  {'':12}  {definition.notes}")


@engines_app.command("list")
def engines_list(
    format: Annotated[str, typer.Option("--format", help="table (default) or json.")] = "table",
    data_dir: DataDirOpt = None,
) -> None:
    """Detect the external engines. Read-only: nothing is installed or downloaded."""
    detections = _detections(_data_dir(data_dir))
    if format == "json":
        payload = {
            "engines": [
                {
                    **detection.to_dict(),
                    "display_name": engines.ENGINES_BY_ID[detection.engine_id].display_name,
                    "is_scanner": engines.ENGINES_BY_ID[detection.engine_id].is_scanner,
                    "is_service": engines.ENGINES_BY_ID[detection.engine_id].is_service,
                    "official_source": engines.ENGINES_BY_ID[detection.engine_id].official_source,
                }
                for detection in detections
            ]
        }
        console.print_json(json.dumps(payload))
    elif format == "table":
        _render_detections(detections)
        console.print()
        console.print(
            "[dim]SecuriON detects every engine and can install one that ships as a pip "
            "package, after showing the plan. Engines distributed as release binaries or "
            "services are installed by you from their official source; each is a separate "
            "tool with its own runtime and licence.[/dim]"
        )
    else:
        console.print(f"unknown format {format!r}; choose table or json.")
        raise typer.Exit(ExitCode.INVALID_INPUT)
    raise typer.Exit(ExitCode.OK)


@engines_app.command("info")
def engines_info(
    engine_id: Annotated[str, typer.Argument(help="Engine id, e.g. semgrep.")],
    format: Annotated[str, typer.Option("--format", help="table (default) or json.")] = "table",
) -> None:
    """Show what one engine is, how it is installed, and its official source."""
    definition = engines.ENGINES_BY_ID.get(engine_id.strip().lower())
    if definition is None:
        console.print(
            f"Unknown engine {engine_id!r}. Known: {', '.join(sorted(engines.ENGINES_BY_ID))}."
        )
        raise typer.Exit(ExitCode.INVALID_INPUT)

    detection = engines.detect(definition)
    if format == "json":
        console.print_json(
            json.dumps(
                {
                    **definition.__dict__,
                    "install_method": definition.install_method.value,
                    "state": detection.to_dict(),
                }
            )
        )
    elif format == "table":
        table = Table(title=definition.display_name, box=table_box())
        table.add_column("Field", style="bold")
        table.add_column("Value", overflow="fold")
        table.add_row("Engine id", definition.engine_id)
        table.add_row(
            "Role", "scanner" if definition.is_scanner else "device bridge (not a scanner)"
        )
        table.add_row("Install method", definition.install_method.value)
        table.add_row("Official source", definition.official_source)
        table.add_row("Status", detection.status.value)
        table.add_row("Version", detection.version or "-")
        table.add_row("Path", detection.path or "-")
        if definition.minimum_version:
            table.add_row("Minimum version", definition.minimum_version)
        if definition.notes:
            table.add_row("Notes", definition.notes)
        console.print(table)
    else:
        console.print(f"unknown format {format!r}; choose table or json.")
        raise typer.Exit(ExitCode.INVALID_INPUT)
    raise typer.Exit(ExitCode.OK)


@app.command("setup")
def setup_cmd(
    engine_id: Annotated[
        str | None,
        typer.Argument(help="Engine to install, e.g. semgrep. Omit to check all."),
    ] = None,
    check: Annotated[
        bool,
        typer.Option("--check", help="Report what is present and what is missing."),
    ] = False,
    all_engines: Annotated[
        bool,
        typer.Option("--all", help="Walk every missing engine (installs pip engines only)."),
    ] = False,
    yes: Annotated[
        bool,
        typer.Option("--yes", help="Give consent to install the named engine."),
    ] = False,
    dry_run: Annotated[
        bool,
        typer.Option("--dry-run", help="Show the plan; change nothing."),
    ] = False,
    from_url: Annotated[
        str | None,
        typer.Option(
            "--from-url",
            help="Official HTTPS release URL, for an engine shipped as a binary.",
        ),
    ] = None,
    checksum: Annotated[
        str | None,
        typer.Option(
            "--checksum",
            help="Published SHA-256/SHA-512 digest for --from-url. Required with it.",
        ),
    ] = None,
    target: Annotated[
        str | None,
        typer.Option("--target", help="Directory inside the archive that holds the binary."),
    ] = None,
    data_dir: DataDirOpt = None,
) -> None:
    """Detect engines, and install one when it is asked for.

    Detection comes first: an engine that is already usable is never reinstalled.
    Without ``--yes`` nothing is installed — the command shows the exact argv, the
    official source and the scope, then stops. Exit ``3`` means something is missing
    or unimplemented, so this can gate a setup step in a pipeline.

    SecuriON never downloads a release binary, never elevates privileges, and never
    edits PATH or a shell profile. Only pip-installable engines can be installed here;
    the rest report their official source.
    """

    resolved = _data_dir(data_dir)

    if engine_id is not None:
        _setup_one_engine(
            engine_id,
            resolved,
            yes=yes,
            dry_run=dry_run,
            from_url=from_url,
            checksum=checksum,
            target=target,
        )
        return

    if from_url is not None or checksum is not None:
        console.print("--from-url and --checksum apply to one engine: name it.")
        raise typer.Exit(ExitCode.INVALID_INPUT)

    if all_engines:
        _setup_all(resolved, yes=yes, dry_run=dry_run)
        return

    detections = _detections(resolved)
    _remember_detections(resolved, detections)
    _render_detections(detections, verbose=True)

    missing = [d for d in detections if d.status is engines.EngineStatus.MISSING]
    needs_config = [d for d in detections if d.status is engines.EngineStatus.NEEDS_CONFIGURATION]
    console.print()
    if missing or needs_config:
        console.print(
            f"Missing: {', '.join(d.engine_id for d in missing) or 'none'}. "
            f"Needs an endpoint: {', '.join(d.engine_id for d in needs_config) or 'none'}."
        )
        console.print(
            "Install one with `securion setup <engine>` (pip engines only), or from its "
            "official source: `securion engines info <engine>`.",
            style="dim",
        )
    else:
        console.print("Every engine is present.")
    if check:
        raise typer.Exit(ExitCode.MISSING_DEPENDENCY if missing else ExitCode.OK)
    raise typer.Exit(ExitCode.OK)


def _setup_one_engine(
    engine_id: str,
    data_dir: Path,
    *,
    yes: bool,
    dry_run: bool,
    from_url: str | None = None,
    checksum: str | None = None,
    target: str | None = None,
) -> None:
    """Install one engine, or explain why it cannot be installed here."""
    from securion.engines import install as install_service

    definition = engines.ENGINES_BY_ID.get(engine_id.strip().lower())
    if definition is None:
        console.print(
            f"Unknown engine {engine_id!r}. Known: {', '.join(sorted(engines.ENGINES_BY_ID))}."
        )
        raise typer.Exit(ExitCode.INVALID_INPUT)

    binary_flags = (from_url, checksum)
    if any(binary_flags):
        _setup_binary_engine(
            definition,
            data_dir,
            yes=yes,
            dry_run=dry_run,
            from_url=from_url,
            checksum=checksum,
            target=target,
        )
        return

    if definition.install_method is not engines.InstallMethod.PIP:
        console.print(
            f"{definition.display_name} ships as a release binary or a service, so pip "
            f"cannot install it. Supply the official artifact:\n"
            f"  securion setup {definition.engine_id} --from-url <official https URL> "
            f"--checksum <published digest>"
        )
        console.print(f"Official source: {definition.official_source}", style="dim")
        raise typer.Exit(ExitCode.MISSING_DEPENDENCY)

    detection = engines.detect(
        definition, registered_path=SetupRegistry(data_dir).path_for(definition.engine_id)
    )

    outcome = install_service.install(
        definition,
        detection=detection,
        confirmed=yes,
        dry_run=dry_run,
        verify=lambda: engines.detect(definition),
    )

    if outcome.reused:
        console.print(f"{definition.display_name} is already available: {outcome.detail}")
        raise typer.Exit(ExitCode.OK)

    if outcome.plan is not None and (outcome.cancelled or outcome.dry_run):
        console.print(outcome.plan.describe())
        if outcome.cancelled:
            console.print(
                "\nNothing was installed. Re-run with --yes to proceed, or --dry-run to "
                "see the plan only.",
                style="dim",
            )
        else:
            console.print("\nDry run: nothing was installed.", style="dim")
        raise typer.Exit(ExitCode.OK if outcome.dry_run else ExitCode.MISSING_DEPENDENCY)

    if outcome.succeeded:
        _remember_detections(data_dir, [engines.detect(definition)])
        console.print(f"{definition.display_name}: {outcome.detail}")
        raise typer.Exit(ExitCode.OK)

    console.print(f"{definition.display_name}: {outcome.detail}")
    raise typer.Exit(
        ExitCode.MISSING_DEPENDENCY
        if outcome.status is engines.EngineStatus.MISSING
        else ExitCode.ENGINE_ERROR
    )


def _setup_all(data_dir: Path, *, yes: bool, dry_run: bool) -> None:
    """Walk every engine, installing only what this release can install safely.

    Engines without a pip route are reported with their official source rather than
    skipped silently: "nothing happened" and "you must do this yourself" are different
    facts, and only one of them is true for each engine.
    """
    from securion.engines import install as install_service

    detections = _detections(data_dir)
    installable: list[engines.EngineDefinition] = []
    manual: list[engines.EngineDefinition] = []

    for detection in detections:
        definition = engines.ENGINES_BY_ID[detection.engine_id]
        if detection.status is engines.EngineStatus.AVAILABLE:
            console.print(f"  {definition.engine_id:12} already available (reused)")
            continue
        if definition.install_method is engines.InstallMethod.PIP:
            installable.append(definition)
        else:
            manual.append(definition)

    for definition in manual:
        console.print(
            f"  {definition.engine_id:12} not installable here; official source: "
            f"{definition.official_source}"
        )

    if not installable:
        console.print("\nNothing to install through pip; nothing was installed.")
        raise typer.Exit(ExitCode.OK if not manual else ExitCode.MISSING_DEPENDENCY)

    plans = [
        install_service.build_pip_plan(definition, python_executable=sys.executable)
        for definition in installable
    ]

    if not yes or dry_run:
        console.print("\nWould install through pip:")
        for plan in plans:
            console.print(f"  {plan.engine_id:12} {' '.join(plan.argv)}")
        console.print(
            "\nNothing was installed. Re-run with --yes to proceed.",
            style="dim",
        )
        raise typer.Exit(ExitCode.OK if dry_run else ExitCode.MISSING_DEPENDENCY)

    failed = False
    for definition in installable:
        outcome = install_service.install(
            definition,
            detection=engines.detect(definition),
            confirmed=True,
            verify=lambda definition=definition: engines.detect(definition),
        )
        console.print(f"  {definition.engine_id:12} {outcome.detail}")
        if outcome.succeeded:
            _remember_detections(data_dir, [engines.detect(definition)])
        else:
            failed = True

    raise typer.Exit(ExitCode.ENGINE_ERROR if failed else ExitCode.OK)


@app.command("update")
def update_cmd(
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Show the command; change nothing.")
    ] = False,
    yes: Annotated[bool, typer.Option("--yes", help="Give consent to update SecuriON.")] = False,
    format: Annotated[str, typer.Option("--format", help="table (default) or json.")] = "table",
) -> None:
    """Update SecuriON itself.

    Engines are not updated by this command. V2.1 section 3 requires a separately
    approved option for that, and there is none yet — so there is no flag that looks
    like it does and quietly does not.
    """
    argv = [sys.executable, "-m", "pip", "install", "--upgrade", "securion-cli"]
    payload = {
        "package": "securion-cli",
        "scope": "securion-only",
        "action": "noop" if (dry_run or not yes) else "executed",
        "command": argv,
        "engines_updated": [],
    }

    if format == "json":
        console.print_json(json.dumps(payload))
    elif format == "table":
        console.print("Update SecuriON only: " + " ".join(argv))
        console.print("[dim]Engine updates need separate approval and are not implemented.[/dim]")
    else:
        console.print(f"unknown format {format!r}; choose table or json.")
        raise typer.Exit(ExitCode.INVALID_INPUT)

    if dry_run or not yes:
        if format != "json":
            console.print("Nothing was updated. Re-run with --yes to proceed.", style="dim")
        raise typer.Exit(ExitCode.OK)
    raise typer.Exit(ExitCode.MISSING_DEPENDENCY)


def _setup_binary_engine(
    definition: engines.EngineDefinition,
    data_dir: Path,
    *,
    yes: bool,
    dry_run: bool,
    from_url: str | None,
    checksum: str | None,
    target: str | None,
) -> None:
    """Install a release-binary engine from an official URL the user supplied.

    Neither the URL nor the digest has a default: V2.1 §5 forbids guessing a release
    asset, and an unverified binary is not installed. Both must be present, the URL must
    be HTTPS, and the digest must be well formed, or nothing happens.
    """
    from securion.engines import binary as binary_service
    from securion.engines.download import Checksum, DownloadError, require_https

    if definition.install_method is engines.InstallMethod.PIP:
        console.print(
            f"{definition.display_name} installs through pip. Drop --from-url and use "
            f"`securion setup {definition.engine_id}`."
        )
        raise typer.Exit(ExitCode.INVALID_INPUT)

    if from_url is None:
        console.print(
            f"--checksum was given without --from-url. Supply the official release URL "
            f"as well: {definition.official_source}"
        )
        raise typer.Exit(ExitCode.INVALID_INPUT)

    if checksum is None:
        console.print(
            "A published checksum is required with --from-url. Passing one from the "
            "official release page is what makes the download verifiable; without it "
            "nothing is installed."
        )
        raise typer.Exit(ExitCode.INVALID_INPUT)

    try:
        require_https(from_url)
        digest = Checksum(
            "sha512" if len(checksum.strip()) == 128 else "sha256",
            checksum,
            "supplied on the command line",
        )
    except (DownloadError, ValueError) as exc:
        console.print(f"{exc}")
        raise typer.Exit(ExitCode.INVALID_INPUT) from None

    detection = engines.detect(
        definition, registered_path=SetupRegistry(data_dir).path_for(definition.engine_id)
    )
    install_root = data_dir / "engines"

    outcome = binary_service.install_binary(
        definition,
        binary_service.BinaryRequest(
            engine_id=definition.engine_id,
            asset_url=from_url,
            checksum=digest,
            binary_subdir=target,
        ),
        install_root=install_root,
        detection=detection,
        confirmed=yes,
        dry_run=dry_run,
        verify=lambda: engines.detect(definition),
    )

    if outcome.reused:
        console.print(f"{definition.display_name} is already available: {outcome.detail}")
        raise typer.Exit(ExitCode.OK)
    if outcome.dry_run:
        console.print(outcome.detail)
        console.print("Dry run: nothing was downloaded.", style="dim")
        raise typer.Exit(ExitCode.OK)
    if outcome.succeeded:
        registry = SetupRegistry(data_dir)
        registry.record(
            definition.engine_id,
            path=str(outcome.installed_path),
            method=definition.install_method.value,
            source=from_url,
            verified=True,
            scope="user-local",
        )
        console.print(f"{definition.display_name}: {outcome.detail}")
        console.print(
            f"Add {outcome.installed_path.parent} to PATH, or run `securion engines list` "
            f"to confirm detection.",
            style="dim",
        )
        raise typer.Exit(ExitCode.OK)

    console.print(f"{definition.display_name}: {outcome.detail}")
    raise typer.Exit(ExitCode.ENGINE_ERROR)


# -- assessment commands (not implemented in Phase 1) -----------------------


def _not_implemented(feature: str, phase: str, *, pause: bool = False) -> None:
    """State plainly that nothing ran. Never emit a simulated status line.

    Colours carry no information here: the label says NOT IMPLEMENTED whether or
    not the terminal can render colour (TERMINAL_UI_DESIGN.md section 10).
    """
    console.print(status_text("unsupported"), end=" ")
    console.print(f"{feature}: NOT IMPLEMENTED. This capability arrives in {phase}.")
    console.print("No scan was performed and no results were produced.", style="dim")
    console.print("SecuriON never simulates scan output.", style="dim")
    if pause:
        # Interactive: return to the menu rather than exiting the session.
        return
    raise typer.Exit(ExitCode.MISSING_DEPENDENCY)


@web_app.command("scan")
def web_scan(
    url: Annotated[str, typer.Option("--url", help="Target URL.")],
    scope: Annotated[
        Path | None,
        typer.Option("--scope", help="Authorization scope file. Required: no scope, no scan."),
    ] = None,
    profile: Annotated[
        str, typer.Option("--profile", help="passive (default) or standard.")
    ] = "passive",
    confirm_authorized: Annotated[
        bool,
        typer.Option(
            "--confirm-authorized",
            help="Acknowledge authorization. Required for 'standard'; never bypasses scope.",
        ),
    ] = False,
    source: Annotated[
        Path | None, typer.Option("--source", help="Optional web source directory to analyze too.")
    ] = None,
    adapters: Annotated[
        str | None, typer.Option("--adapters", help="Comma-separated adapter ids.")
    ] = None,
    tls: Annotated[
        bool,
        typer.Option(
            "--tls",
            help="Also assess TLS (https targets). Recorded NOT RUN when the probe fails.",
        ),
    ] = False,
    zap_url: Annotated[
        str | None,
        typer.Option(
            "--zap-url",
            help="Base URL of a running ZAP daemon, for the 'zap' adapter.",
        ),
    ] = None,
    zap_api_key: Annotated[
        str | None,
        typer.Option(
            "--zap-api-key",
            help="ZAP API key, if the daemon requires one.",
        ),
    ] = None,
    identities: Annotated[
        Path | None,
        typer.Option(
            "--identities",
            help=(
                "YAML file with two authorised identities and the URLs to compare them "
                "against (WEB-B). Values are used, never recorded."
            ),
        ),
    ] = None,
    data_dir: DataDirOpt = None,
    format: FormatOpt = "table",
) -> None:
    """Assess a running web application's HTTP security configuration.

    Every request is authorized by the scope file. An out-of-scope redirect is
    refused, not followed. No payload is sent: this is observation only.
    """
    if scope is None:
        console.print(
            "A scope file is required for web assessment: --scope PATH. "
            "No scope, no network request."
        )
        raise typer.Exit(ExitCode.INVALID_INPUT)

    resolved_data_dir = _data_dir(data_dir)
    options = web_scan_service.WebScanOptions(
        url=url,
        scope_path=scope.expanduser().resolve(),
        profile=profile,
        source=source.expanduser().resolve() if source is not None else None,
        confirm_authorized=confirm_authorized,
        adapters=tuple(_split_csv(adapters)),
        tls=tls,
        zap_url=zap_url,
        zap_api_key=zap_api_key,
        identities_path=identities,
    )

    try:
        result, _report_dir, audit_log = web_scan_service.execute(options, resolved_data_dir)
    except web_scan_service.WebScanError as exc:
        console.print(str(exc))
        raise typer.Exit(ExitCode.INVALID_INPUT) from None
    except KeyboardInterrupt:
        console.print("Cancelled. Partial results, if any, were saved.")
        raise typer.Exit(ExitCode.CANCELLED) from None

    SESSION.json_output = format == "json"
    stored = reports.load(resolved_data_dir, result.scan.scan_id)

    if format == "json":
        if stored is not None:
            document = json.loads(reports.render_json_document(stored))
            # `stored` was loaded after persistence, so it already carries the log;
            # this keeps the live view identical if persistence is ever skipped.
            document["scan"]["audit_log"] = audit_log
            console.print_json(json.dumps(document))
    else:
        _print_banner(format)
        if stored is not None:
            reports.render_summary(console, stored)
            if audit_log:
                console.print()
                console.print(f"Requests made: {len(audit_log)}", style="dim")

    raise typer.Exit(_scan_exit_code(result))


@api_app.command("scan")
def api_scan(
    base_url: Annotated[str, typer.Option("--base-url", help="API base URL.")],
    profile: Annotated[
        str, typer.Option("--profile", help="static|passive|standard|custom.")
    ] = "passive",
    scope: Annotated[Path | None, typer.Option("--scope", help="Authorization scope file.")] = None,
    confirm_authorized: Annotated[bool, typer.Option("--confirm-authorized")] = False,
    data_dir: DataDirOpt = None,
) -> None:
    """Assess an API (Phase 3)."""
    _ = (base_url, profile, scope, confirm_authorized, data_dir)
    _not_implemented("API assessment", "Phase 3")


@code_app.command("scan")
def code_scan(
    path: Annotated[Path, typer.Option("--path", help="Source directory to assess.")],
    profile: Annotated[
        str, typer.Option("--profile", help="Only 'static' for local source.")
    ] = "static",
    checks: Annotated[
        str | None,
        typer.Option("--checks", help="Comma-separated groups: sast, secrets, dependencies."),
    ] = None,
    adapters: Annotated[
        str | None,
        typer.Option("--adapters", help="Comma-separated adapter ids (overrides --checks)."),
    ] = None,
    allow_advisory_network: Annotated[
        bool,
        typer.Option(
            "--allow-advisory-network",
            help=(
                "Consent to query a public vulnerability database for dependency analysis. "
                "Sends package names and versions only; no code leaves the machine."
            ),
        ),
    ] = False,
    data_dir: DataDirOpt = None,
    format: FormatOpt = "table",
) -> None:
    """Assess source code: static analysis, secrets and dependency checks.

    No network access to the target occurs. Dependency analysis reaches a public
    advisory database, and only with --allow-advisory-network.
    """
    resolved_data_dir = _data_dir(data_dir)
    options = code_scan_service.CodeScanOptions(
        path=path.expanduser().resolve(),
        profile=profile,
        adapters=tuple(_split_csv(adapters)),
        checks=tuple(_split_csv(checks)),
        allow_advisory_network=allow_advisory_network,
    )

    try:
        result, _report_dir = code_scan_service.execute(options, resolved_data_dir)
    except code_scan_service.ScanInputError as exc:
        console.print(str(exc))
        raise typer.Exit(ExitCode.INVALID_INPUT) from None
    except KeyboardInterrupt:
        console.print("Cancelled. Partial results, if any, were saved.")
        raise typer.Exit(ExitCode.CANCELLED) from None

    SESSION.json_output = format == "json"
    if format == "json":
        stored = reports.load(resolved_data_dir, result.scan.scan_id)
        if stored is not None:
            console.print_json(reports.render_json_document(stored))
    else:
        _print_banner(format)
        show = reports.load(resolved_data_dir, result.scan.scan_id)
        if show is not None:
            # render_summary already prints the report location and the disclaimer.
            reports.render_summary(console, show)

    raise typer.Exit(_scan_exit_code(result))


def _split_csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [part.strip() for part in value.split(",") if part.strip()]


def _scan_exit_code(result: object) -> ExitCode:
    """Map an orchestrated result to the documented exit code.

    Order matters: findings win over a partial run so CI still fails the build.

    A scan where nothing executed because an engine was absent is exit 3
    (``MISSING_DEPENDENCY``), not 4: the contract reserves 4 for an engine that ran
    and failed. The distinction is what tells a user to install something rather
    than to investigate a crash. A run that timed out or errored part-way stays 4.
    """
    from securion.models import ScanStatus, ToolRunStatus

    scan = getattr(result, "scan", None)
    findings = getattr(result, "findings", [])
    runs = list(getattr(result, "tool_runs", []) or [])

    if findings:
        return ExitCode.FINDINGS
    if scan is not None and scan.status is ScanStatus.COMPLETED:
        return ExitCode.OK
    if scan is not None and scan.status is ScanStatus.CANCELLED:
        return ExitCode.CANCELLED
    if runs and all(run.status is ToolRunStatus.NOT_RUN for run in runs):
        return ExitCode.MISSING_DEPENDENCY
    return ExitCode.ENGINE_ERROR


@mobile_app.command("scan")
def mobile_scan(
    apk: Annotated[Path, typer.Option("--apk", help="APK file to analyze.")],
    profile: Annotated[
        str, typer.Option("--profile", help="Only 'static': an APK is analyzed offline.")
    ] = "static",
    checks: Annotated[
        str | None,
        typer.Option("--checks", help="Comma-separated: manifest, secrets."),
    ] = None,
    mobsf: Annotated[
        bool,
        typer.Option(
            "--mobsf",
            help="Also run MobSF. Requires a local MobSF server; the APK is uploaded to it.",
        ),
    ] = False,
    mobsf_url: Annotated[
        str | None,
        typer.Option("--mobsf-url", help="MobSF base URL. Default http://127.0.0.1:8000."),
    ] = None,
    allow_remote_mobsf: Annotated[
        bool,
        typer.Option(
            "--allow-remote-mobsf",
            help=(
                "Consent to sending the APK to a MobSF instance that is not on loopback. "
                "An APK is the application's own code; only do this deliberately."
            ),
        ),
    ] = False,
    data_dir: DataDirOpt = None,
    format: FormatOpt = "table",
) -> None:
    """Static analysis of an Android APK: manifest configuration and packaged secrets.

    The APK is read locally. `--mobsf` optionally uploads it to a MobSF server, which
    must be on this machine unless `--allow-remote-mobsf` is also given.
    """
    if profile != "static":
        console.print(
            f"APK analysis is 'static' only; got profile {profile!r}. Runtime assessment "
            "against a device is a separate command and a later phase."
        )
        raise typer.Exit(ExitCode.INVALID_INPUT)

    resolved_data_dir = _data_dir(data_dir)
    requested = tuple(_split_csv(checks))
    options = mobile_scan_service.MobileScanOptions(
        apk=apk.expanduser().resolve(),
        checks=requested,
        include_secrets=not requested or "secrets" in requested,
        use_mobsf=mobsf,
        mobsf_base_url=mobsf_url,
        allow_remote_mobsf=allow_remote_mobsf,
    )

    try:
        result, _report_dir = mobile_scan_service.execute(options, resolved_data_dir)
    except mobile_scan_service.MobileScanError as exc:
        console.print(str(exc))
        raise typer.Exit(ExitCode.INVALID_INPUT) from None
    except KeyboardInterrupt:
        console.print("Cancelled.")
        raise typer.Exit(ExitCode.CANCELLED) from None

    SESSION.json_output = format == "json"
    stored = reports.load(resolved_data_dir, result.scan.scan_id)
    if format == "json":
        if stored is not None:
            console.print_json(reports.render_json_document(stored))
    else:
        _print_banner(format)
        if stored is not None:
            reports.render_summary(console, stored)

    raise typer.Exit(_scan_exit_code(result))


@mobile_app.command("source")
def mobile_source(
    path: Annotated[Path, typer.Option("--path", help="Android project directory.")],
    profile: Annotated[
        str, typer.Option("--profile", help="Only 'static': source is analyzed offline.")
    ] = "static",
    data_dir: DataDirOpt = None,
    format: FormatOpt = "table",
) -> None:
    """Static analysis of Android Java/Kotlin source.

    Manifest configuration is covered by `mobile scan` on an APK, which reads the
    compiled manifest. Nothing here is executed or uploaded.
    """
    resolved_data_dir = _data_dir(data_dir)
    options = mobile_scan_service.MobileSourceOptions(
        path=path.expanduser().resolve(), profile=profile
    )

    try:
        result, _report_dir = mobile_scan_service.execute_source(options, resolved_data_dir)
    except mobile_scan_service.MobileScanError as exc:
        console.print(str(exc))
        raise typer.Exit(ExitCode.INVALID_INPUT) from None
    except KeyboardInterrupt:
        console.print("Cancelled.")
        raise typer.Exit(ExitCode.CANCELLED) from None

    SESSION.json_output = format == "json"
    stored = reports.load(resolved_data_dir, result.scan.scan_id)
    if format == "json":
        if stored is not None:
            console.print_json(reports.render_json_document(stored))
    else:
        _print_banner(format)
        if stored is not None:
            reports.render_summary(console, stored)

    raise typer.Exit(_scan_exit_code(result))


@mobile_app.command("runtime")
def mobile_runtime(
    package: Annotated[str, typer.Option("--package", help="Package identifier.")],
    device: Annotated[str | None, typer.Option("--device", help="emulator-5554 or serial.")] = None,
    data_dir: DataDirOpt = None,
) -> None:
    """Assess a running Android app on a selected device (Phase 5)."""
    _ = (package, device, data_dir)
    _not_implemented("Android runtime assessment", "Phase 5")


__all__ = ["MENU_ENTRIES", "app", "console"]
