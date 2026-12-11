"""SecuriON CLI (Typer). Command handlers delegate; they do not scan."""

from __future__ import annotations

import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console

from securion import __version__
from securion.core.config import load_config, validate_config_file
from securion.core.exit_codes import ExitCode
from securion.core.logging import configure_logging
from securion.core.scope import Scope
from securion.interactive import MENU_ENTRIES, entry_for, render_menu
from securion.main_help import ROOT_HELP
from securion.services import demo, doctor, reports
from securion.terminal import (
    banner,
    configure_typer_boxes,
    make_console,
    status_text,
    supports_unicode,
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

for name, sub in (
    ("config", config_app),
    ("scope", scope_app),
    ("scan", scan_app),
    ("report", report_app),
    ("web", web_app),
    ("api", api_app),
    ("code", code_app),
    ("mobile", mobile_app),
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
    _print_banner()
    while True:
        console.print()
        console.print(render_menu())
        try:
            choice = typer.prompt("Select", default="0", show_default=False)
        except (typer.Abort, KeyboardInterrupt, EOFError):
            console.print("\nCancelled.")
            raise typer.Exit(ExitCode.CANCELLED) from None

        entry = entry_for(choice)
        if entry is None:
            console.print(f"Unrecognised option: {choice!r}. Enter one of 1, 2, 0.")
            continue
        if entry.key == "0":
            raise typer.Exit(ExitCode.OK)

        console.print()
        _not_implemented(entry.label, entry.phase or "a later phase", pause=True)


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
    format: Annotated[str, typer.Option("--format", help="html or json.")] = "html",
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
    except ValueError as exc:
        console.print(str(exc))
        raise typer.Exit(ExitCode.INVALID_INPUT) from None

    console.print(f"Wrote {written}")
    raise typer.Exit(ExitCode.FINDINGS if result.findings else ExitCode.OK)


@report_app.command("demo")
def report_demo(data_dir: DataDirOpt = None) -> None:
    """Persist an empty demo scan and export its reports.

    This records a scan with no checks executed. It performs no assessment and
    produces no findings.
    """
    result = demo.create(_data_dir(data_dir))
    console.print(result.scan.scan_id)
    raise typer.Exit(ExitCode.OK)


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
    profile: Annotated[
        str, typer.Option("--profile", help="static|passive|standard|custom.")
    ] = "passive",
    scope: Annotated[Path | None, typer.Option("--scope", help="Authorization scope file.")] = None,
    confirm_authorized: Annotated[
        bool,
        typer.Option("--confirm-authorized", help="Acknowledge authorization for active tests."),
    ] = False,
    source: Annotated[Path | None, typer.Option("--source", help="Web source directory.")] = None,
    data_dir: DataDirOpt = None,
) -> None:
    """Assess a web application URL (Phase 3)."""
    _ = (url, profile, scope, confirm_authorized, source, data_dir)
    _not_implemented("Web application assessment", "Phase 3")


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
    path: Annotated[Path, typer.Option("--path", help="Source directory.")],
    profile: Annotated[str, typer.Option("--profile")] = "static",
    checks: Annotated[
        str | None, typer.Option("--checks", help="e.g. dependencies,secrets.")
    ] = None,
    data_dir: DataDirOpt = None,
) -> None:
    """Assess source code (Phase 2)."""
    _ = (path, profile, checks, data_dir)
    _not_implemented("Source-code assessment", "Phase 2")


@mobile_app.command("scan")
def mobile_scan(
    apk: Annotated[Path, typer.Option("--apk", help="APK file.")],
    profile: Annotated[str, typer.Option("--profile")] = "static",
    data_dir: DataDirOpt = None,
) -> None:
    """Assess an Android APK statically (Phase 4)."""
    _ = (apk, profile, data_dir)
    _not_implemented("Android APK assessment", "Phase 4")


@mobile_app.command("source")
def mobile_source(
    path: Annotated[Path, typer.Option("--path", help="Android project directory.")],
    profile: Annotated[str, typer.Option("--profile")] = "static",
    data_dir: DataDirOpt = None,
) -> None:
    """Assess Android source code (Phase 4)."""
    _ = (path, profile, data_dir)
    _not_implemented("Android source assessment", "Phase 4")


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
