"""Source-code assessment service (Phase 2).

Owns the workflow between the CLI and the orchestrator: validate inputs, map
`--checks` names to adapters, run, persist, and render. Command bodies stay flat.
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from pathlib import Path

from securion.adapters.registry import UnknownAdapterError, build_default_registry
from securion.core.orchestrator import OrchestrationResult, Orchestrator
from securion.services import reports
from securion.storage.repository import ScanRepository

#: `--checks` name -> adapter ids that satisfy it. A name is a user-facing
#: grouping; adapters are the implementation.
CHECK_GROUPS: dict[str, tuple[str, ...]] = {
    "sast": ("semgrep",),
    "secrets": ("securion-secrets",),
    "dependencies": ("pip-audit",),
}

#: The profile a local source scan may use. Anything else would imply a network
#: assessment against the code, which SecuriON does not do.
ALLOWED_PROFILE = "static"


class ScanInputError(ValueError):
    """User input cannot be turned into a valid scan."""


@dataclass(frozen=True)
class CodeScanOptions:
    path: Path
    profile: str = "static"
    adapters: tuple[str, ...] = ()
    checks: tuple[str, ...] = ()
    allow_advisory_network: bool = False


def resolve_adapters(options: CodeScanOptions) -> list[str]:
    """Turn the user's selection into adapter ids, rejecting anything unknown.

    Explicit ``--adapters`` wins; otherwise ``--checks`` groups are expanded; with
    neither, every adapter that supports a codebase runs.
    """
    registry = build_default_registry()
    known = set(registry.ids())

    unknown_groups = [name for name in options.checks if name not in CHECK_GROUPS]
    if unknown_groups:
        raise ScanInputError(
            f"unknown check(s): {', '.join(unknown_groups)}. "
            f"Known checks: {', '.join(sorted(CHECK_GROUPS))}."
        )

    if options.adapters:
        unknown = [name for name in options.adapters if name not in known]
        if unknown:
            raise ScanInputError(
                f"unknown adapter(s): {', '.join(unknown)}. Registered: {', '.join(sorted(known))}."
            )
        return list(options.adapters)

    if options.checks:
        selected: list[str] = []
        for name in options.checks:
            for adapter_id in CHECK_GROUPS[name]:
                if adapter_id in known and adapter_id not in selected:
                    selected.append(adapter_id)
        return selected

    return registry.for_target_type("codebase")


def validate(options: CodeScanOptions) -> None:
    """Reject input problems before an engine is touched."""
    if not options.path.exists():
        raise ScanInputError(f"path does not exist: {options.path}")
    if not options.path.is_dir():
        raise ScanInputError(f"path is not a directory: {options.path}")
    if options.profile != ALLOWED_PROFILE:
        raise ScanInputError(
            f"source-code assessment is '{ALLOWED_PROFILE}' only; got profile "
            f"{options.profile!r}. Use it for a local repository with no network access."
        )


def execute(options: CodeScanOptions, data_dir: Path) -> tuple[OrchestrationResult, Path]:
    """Run the scan, persist it, and export the reports.

    Returns the result and its report directory. Persistence happens once; the
    terminal view and the report files are both rendered from this same result.
    """
    validate(options)
    adapter_ids = resolve_adapters(options)

    report_dir = data_dir / "reports" / "__pending__"
    raw_dir = data_dir / "reports" / "__pending_raw__"

    orchestrator = Orchestrator()
    try:
        result = orchestrator.run_code_scan(
            path=options.path,
            adapter_ids=adapter_ids,
            raw_root=raw_dir,
            allow_advisory_network=options.allow_advisory_network,
        )
    except UnknownAdapterError as exc:  # pragma: no cover - guarded by resolve_adapters
        raise ScanInputError(str(exc)) from exc

    # Move raw artifacts under the real scan id so a report is self-contained.
    report_dir = data_dir / "reports" / result.scan.scan_id
    relocate_raw_artifacts(result, raw_dir, report_dir / "raw")

    db = reports.open_database(data_dir)
    try:
        Orchestrator.persist(result, ScanRepository(db))
    finally:
        db.close()

    stored = reports.load(data_dir, result.scan.scan_id)
    if stored is not None:
        reports.write_metadata(stored)
        reports.export(stored, "html")
        reports.export(stored, "json")
    return result, report_dir


def relocate_raw_artifacts(result: OrchestrationResult, pending: Path, target: Path) -> None:
    """Put raw engine output next to the report and repoint the recorded paths.

    The directory is created even when no adapter produced an artifact, so the
    report always has a predictable raw location. A report reader should not have
    to guess whether "no raw directory" means "nothing was recorded" or "the path
    moved".

    An adapter may write into ``<pending>/<adapter>/file`` or straight into
    ``<pending>/file``. The adapter name is taken from the recorded tool runs, not
    from the file's parent directory: a file written at the top level would otherwise
    be filed under the staging directory's own name.
    """
    target.mkdir(parents=True, exist_ok=True)
    if result.artifacts:
        relocated: dict[str, Path] = {}
        for name, path in result.artifacts.items():
            adapter_dir = _adapter_directory_for(result, path)
            destination_dir = target / adapter_dir
            destination_dir.mkdir(parents=True, exist_ok=True)
            destination = destination_dir / path.name
            try:
                path.replace(destination)
            except OSError:
                relocated[name] = path
                continue
            relocated[name] = destination
        result.artifacts = relocated
    if pending.exists():
        _remove_empty_tree(pending)


def _adapter_directory_for(result: OrchestrationResult, path: Path) -> str:
    """Directory name to file an artifact under.

    Prefers the adapter that produced the run, so an artifact written straight into
    the staging directory is still filed under the adapter's name rather than under
    the staging directory's own name. The recorded paths are then self-describing:
    ``raw/<adapter>/<file>``.
    """
    if len(result.tool_runs) == 1 and result.tool_runs[0].adapter_id:
        return result.tool_runs[0].adapter_id
    return path.parent.name


def _remove_empty_tree(root: Path) -> None:
    """Remove a tree of empty directories, deepest first."""
    if not root.exists():
        return
    directories = sorted(
        (p for p in root.rglob("*") if p.is_dir()),
        key=lambda p: len(p.parts),
        reverse=True,
    )
    for directory in directories:
        with contextlib.suppress(OSError):
            directory.rmdir()  # succeeds only while empty
    with contextlib.suppress(OSError):
        root.rmdir()
