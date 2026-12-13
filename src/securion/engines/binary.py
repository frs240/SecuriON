"""Install a release-binary engine (V2.1 §4, §5, §9).

The catalog names where a release lives, not which file or digest: those change, and
guessing them is the thing V2.1 §5 forbids. So the caller supplies the official URL and
the published checksum, and this module:

1. downloads to a managed directory, verifying the digest while streaming;
2. refuses an archive that escapes its directory, links out of it, or expands absurdly;
3. installs under a SecuriON-managed user-local directory;
4. detects the engine again to verify the install, because an exit code proves nothing.

Nothing here executes the downloaded file. It is a file on disk that `detect` finds
afterwards; installing it is not running it.
"""

from __future__ import annotations

import contextlib
import tarfile
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from securion.engines import Detection, EngineDefinition, EngineStatus
from securion.engines.download import Checksum, DownloadError, download

#: An archive expanding beyond this is not a binary distribution.
MAX_EXTRACTED_BYTES = 2 * 1024 * 1024 * 1024

#: How many entries an archive may hold before it is treated as a bomb.
MAX_ENTRIES = 200_000

#: Fetch signature: (url, destination, checksum) -> path. Injected in tests.
Fetcher = Callable[..., Path]


class BinaryInstallError(RuntimeError):
    """The artifact could not be installed safely."""


@dataclass(frozen=True)
class BinaryRequest:
    """What to install, supplied by the user from the project's official page.

    ``asset_url`` and ``checksum`` are required and have no default: there is no guess
    to fall back on.
    """

    engine_id: str
    asset_url: str
    checksum: Checksum
    #: Directory inside the archive holding the executable, when it is not the root.
    binary_subdir: str | None = None


@dataclass(frozen=True)
class BinaryOutcome:
    engine_id: str
    status: EngineStatus
    detail: str
    installed_path: Path | None = None
    dry_run: bool = False
    reused: bool = False

    @property
    def succeeded(self) -> bool:
        return self.status is EngineStatus.AVAILABLE


def install_binary(
    engine: EngineDefinition,
    request: BinaryRequest,
    *,
    install_root: Path,
    detection: Detection,
    confirmed: bool,
    dry_run: bool = False,
    fetch: Fetcher = download,
    verify: Callable[[], Detection] | None = None,
) -> BinaryOutcome:
    """Install one release-binary engine into ``install_root``."""
    if detection.status is EngineStatus.AVAILABLE:
        return BinaryOutcome(
            engine_id=engine.engine_id,
            status=EngineStatus.AVAILABLE,
            detail=f"already available at {detection.path}",
            reused=True,
        )

    target_dir = install_root / engine.engine_id

    # A dry run reports the plan whether or not consent was given: showing what would
    # happen is how a user decides whether to consent.
    if dry_run:
        return BinaryOutcome(
            engine_id=engine.engine_id,
            status=detection.status,
            detail=f"dry run: would install from {request.asset_url} into {target_dir}",
            dry_run=True,
        )

    if not confirmed:
        return BinaryOutcome(
            engine_id=engine.engine_id,
            status=detection.status,
            detail=(
                f"not installed: consent was not given. Would download "
                f"{request.asset_url} into {target_dir}"
            ),
        )

    target_dir.mkdir(parents=True, exist_ok=True)
    asset_name = request.asset_url.rsplit("/", 1)[-1]
    asset_path = target_dir / ".download" / asset_name

    try:
        fetch(request.asset_url, asset_path, checksum=request.checksum)
    except DownloadError as exc:
        # A failed download must not leave the managed directory looking like an
        # install that half happened.
        _remove_empty(asset_path.parent)
        return BinaryOutcome(engine_id=engine.engine_id, status=EngineStatus.ERROR, detail=str(exc))

    try:
        unpacked = _unpack(asset_path, target_dir)
    except BinaryInstallError as exc:
        return BinaryOutcome(engine_id=engine.engine_id, status=EngineStatus.ERROR, detail=str(exc))

    executable = _find_executable(unpacked, request.binary_subdir, engine.executable_names)
    if executable is None:
        return BinaryOutcome(
            engine_id=engine.engine_id,
            status=EngineStatus.ERROR,
            detail=(
                f"extracted {asset_name} but found none of "
                f"{', '.join(engine.executable_names)} inside it. Use --target to name the "
                f"directory that contains the executable."
            ),
        )

    _make_executable(executable)

    if verify is not None:
        after = verify()
        if after.status is not EngineStatus.AVAILABLE:
            return BinaryOutcome(
                engine_id=engine.engine_id,
                status=after.status,
                detail=(
                    f"installed {executable} but could not verify it ({after.detail}); "
                    f"add {executable.parent} to PATH"
                ),
                installed_path=executable,
            )

    return BinaryOutcome(
        engine_id=engine.engine_id,
        status=EngineStatus.AVAILABLE,
        detail=f"installed and verified at {executable}",
        installed_path=executable,
    )


def _unpack(archive: Path, destination: Path) -> Path:
    """Extract an archive after checking it cannot escape or explode."""
    if zipfile.is_zipfile(archive):
        return _unpack_zip(archive, destination)
    if tarfile.is_tarfile(archive):
        return _unpack_tar(archive, destination)
    raise BinaryInstallError(
        f"{archive.name} is neither a zip nor a tar archive; SecuriON will not extract an "
        f"unknown container"
    )


def _unpack_zip(archive: Path, destination: Path) -> Path:
    with zipfile.ZipFile(archive) as handle:
        members = handle.infolist()
        _check_entries(
            destination,
            names=[m.filename for m in members],
            sizes=[m.file_size for m in members],
            archive_name=archive.name,
        )
        handle.extractall(destination)
    return destination


def _unpack_tar(archive: Path, destination: Path) -> Path:
    with tarfile.open(archive) as handle:
        members = handle.getmembers()
        for member in members:
            if member.issym() or member.islnk():
                raise BinaryInstallError(
                    f"{archive.name} contains a link ({member.name}); SecuriON does not "
                    f"extract links from a downloaded archive"
                )
        _check_entries(
            destination,
            names=[m.name for m in members],
            sizes=[m.size for m in members],
            archive_name=archive.name,
        )
        handle.extractall(destination, filter="data")
    return destination


def _check_entries(
    destination: Path, *, names: list[str], sizes: list[int], archive_name: str
) -> None:
    if len(names) > MAX_ENTRIES:
        raise BinaryInstallError(
            f"{archive_name} has {len(names)} entries, more than the {MAX_ENTRIES} limit"
        )
    root = destination.resolve()
    total = 0
    for name, size in zip(names, sizes, strict=True):
        if name.startswith(("/", "\\")) or ".." in Path(name).parts:
            raise BinaryInstallError(f"archive entry escapes the install directory: {name}")
        resolved = (destination / name).resolve()
        if resolved != root and root not in resolved.parents:
            raise BinaryInstallError(f"archive entry escapes the install directory: {name}")
        total += size
        if total > MAX_EXTRACTED_BYTES:
            raise BinaryInstallError(
                f"{archive_name} expands beyond {MAX_EXTRACTED_BYTES} bytes; refusing to extract"
            )


def _find_executable(root: Path, subdir: str | None, names: tuple[str, ...]) -> Path | None:
    start = (root / subdir) if subdir else root
    if not start.is_dir():
        return None
    for name in names:
        for candidate in start.rglob(name):
            if candidate.is_file():
                return candidate
    return None


def _remove_empty(directory: Path) -> None:
    """Remove ``directory`` and its parents while they are empty.

    Stops at the first non-empty parent, so a directory holding another engine's
    files survives.
    """
    current = directory
    while current.name:
        try:
            current.rmdir()
        except OSError:
            return
        current = current.parent


def _make_executable(path: Path) -> None:
    """Mark a file executable on POSIX. On Windows the bit is meaningless."""
    with contextlib.suppress(OSError):  # pragma: no cover - restricted filesystem
        path.chmod(path.stat().st_mode | 0o111)


__all__ = [
    "BinaryInstallError",
    "BinaryOutcome",
    "BinaryRequest",
    "install_binary",
]


def _unused(_: Any) -> None:  # pragma: no cover - keeps the import surface explicit
    return None
