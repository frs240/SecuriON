"""Safe APK archive handling.

An APK is an untrusted ZIP file (THREAT_MODEL_AND_SAFETY.md section 3). Before a
byte is read, the archive is checked for the shapes that turn a parser into a
liability:

- path traversal: an entry whose name escapes the archive root
- decompression bombs: an entry that expands far beyond its compressed size
- entry-count and total-size caps, so a crafted archive cannot exhaust memory
- the manifest must actually be present; a "scan" of a manifest-less zip is a
  failure to report, not an empty success
"""

from __future__ import annotations

import zipfile
from pathlib import Path, PurePosixPath
from typing import IO

MANIFEST_NAME = "AndroidManifest.xml"

#: Conservative defaults. An APK larger than this is unusual and worth refusing
#: rather than streaming into memory.
DEFAULT_MAX_ENTRIES = 100_000
DEFAULT_MAX_TOTAL_BYTES = 512 * 1024 * 1024
DEFAULT_MAX_RATIO = 200


class ApkArchiveError(RuntimeError):
    """The archive is unusable, or using it would be unsafe."""


def _is_unsafe_name(name: str) -> bool:
    """True when an entry name escapes the archive root."""
    if not name or name.startswith(("/", "\\")):
        return True
    if len(name) > 1 and name[1] == ":":
        return True
    parts = PurePosixPath(name.replace("\\", "/")).parts
    return ".." in parts


def open_apk(
    path: Path | str,
    *,
    max_entries: int = DEFAULT_MAX_ENTRIES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_ratio: int = DEFAULT_MAX_RATIO,
) -> zipfile.ZipFile:
    """Open an APK after validating its structure.

    The returned handle is a plain :class:`zipfile.ZipFile`; callers must close it.
    """
    archive_path = Path(path)
    if not archive_path.is_file():
        raise ApkArchiveError(f"not a file: {archive_path}")

    try:
        archive = zipfile.ZipFile(archive_path)
    except zipfile.BadZipFile as exc:
        raise ApkArchiveError(f"not a valid APK/ZIP archive: {exc}") from exc
    except OSError as exc:
        raise ApkArchiveError(f"cannot open {archive_path}: {exc}") from exc

    try:
        _validate(
            archive, max_entries=max_entries, max_total_bytes=max_total_bytes, max_ratio=max_ratio
        )
    except ApkArchiveError:
        archive.close()
        raise
    return archive


def _validate(
    archive: zipfile.ZipFile,
    *,
    max_entries: int,
    max_total_bytes: int,
    max_ratio: int,
) -> None:
    infos = archive.infolist()
    if len(infos) > max_entries:
        raise ApkArchiveError(
            f"archive has {len(infos)} entries, more than the {max_entries} limit"
        )

    total = 0
    for info in infos:
        if _is_unsafe_name(info.filename):
            raise ApkArchiveError(f"entry name escapes the archive root: {info.filename!r}")
        total += info.file_size
        if total > max_total_bytes:
            raise ApkArchiveError(
                f"archive decompresses to more than the {max_total_bytes} byte limit"
            )
        if info.compress_size > 0 and info.file_size / info.compress_size > max_ratio:
            raise ApkArchiveError(
                f"entry {info.filename!r} has a compression ratio of "
                f"{info.file_size // info.compress_size}:1, above the {max_ratio}:1 limit"
            )


def read_entry(
    archive: zipfile.ZipFile,
    name: str,
    *,
    max_bytes: int | None = None,
) -> bytes:
    """Read one entry, refusing a name that leaves the archive root."""
    if _is_unsafe_name(name):
        raise ApkArchiveError(f"entry name is outside the archive: {name!r}")
    try:
        info = archive.getinfo(name)
    except KeyError:
        raise ApkArchiveError(f"entry not found: {name!r}") from None
    if max_bytes is not None and info.file_size > max_bytes:
        raise ApkArchiveError(
            f"entry {name!r} is {info.file_size} bytes, above the {max_bytes} byte limit"
        )
    try:
        with archive.open(info) as handle:
            return handle.read(max_bytes if max_bytes is not None else -1)
    except (zipfile.BadZipFile, OSError, RuntimeError) as exc:
        raise ApkArchiveError(f"cannot read {name!r}: {exc}") from exc


def read_manifest(archive: zipfile.ZipFile, *, max_bytes: int = 4 * 1024 * 1024) -> bytes:
    """Read AndroidManifest.xml, which every scannable APK must contain."""
    names = set(archive.namelist())
    if MANIFEST_NAME not in names:
        raise ApkArchiveError(
            f"archive contains no {MANIFEST_NAME}; it is not an Android application package"
        )
    return read_entry(archive, MANIFEST_NAME, max_bytes=max_bytes)


def list_entries(archive: zipfile.ZipFile) -> list[str]:
    return list(archive.namelist())


def read_text_entry(
    archive: zipfile.ZipFile, name: str, *, max_bytes: int = 2 * 1024 * 1024
) -> str:
    """Read a text entry leniently. Malformed bytes are replaced, never raised."""
    return read_entry(archive, name, max_bytes=max_bytes).decode("utf-8", errors="replace")


def synthetic_apk_bytes(manifest: bytes, entries: dict[str, bytes] | None = None) -> bytes:
    """Build an in-memory APK for tests, without touching the filesystem."""
    import io

    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(MANIFEST_NAME, manifest)
        for name, payload in (entries or {}).items():
            archive.writestr(name, payload)
    return buffer.getvalue()


def open_apk_stream(stream: IO[bytes]) -> zipfile.ZipFile:
    """Open an APK from a byte stream, with the same structural validation."""
    try:
        archive = zipfile.ZipFile(stream)
    except zipfile.BadZipFile as exc:
        raise ApkArchiveError(f"not a valid APK/ZIP archive: {exc}") from exc
    try:
        _validate(
            archive,
            max_entries=DEFAULT_MAX_ENTRIES,
            max_total_bytes=DEFAULT_MAX_TOTAL_BYTES,
            max_ratio=DEFAULT_MAX_RATIO,
        )
    except ApkArchiveError:
        archive.close()
        raise
    return archive


__all__ = [
    "MANIFEST_NAME",
    "ApkArchiveError",
    "list_entries",
    "open_apk",
    "open_apk_stream",
    "read_entry",
    "read_manifest",
    "read_text_entry",
    "synthetic_apk_bytes",
]
