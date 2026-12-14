"""Downloading and verifying a release artifact (V2.1 §4, §9).

Two rules from V2.1 shape this module, and both are enforced rather than documented:

- **Never invent checksums.** A digest is either published by the project or supplied by
  the user from its official page. There is no path that installs without one.
- **No guessed URLs or asset names.** Those are inputs supplied by the caller, checked
  against the engine's own catalog. Baking a guess in here would be the most dangerous
  thing an installer could do.

The transfer itself is strict: HTTPS only, streamed, hashed while streaming, moved into
place only after the digest matches, and the partial file deleted on every failure so an
interrupted run cannot be mistaken for a completed one.
"""

from __future__ import annotations

import contextlib
import hashlib
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

#: Streamed bytes are capped so a hostile or misconfigured server cannot fill the disk.
DEFAULT_MAX_BYTES = 512 * 1024 * 1024

_CHUNK = 1024 * 256

_HEX = frozenset("0123456789abcdef")


class _Reader(Protocol):
    def read(self, size: int = -1) -> bytes: ...


#: Opens a URL for reading. Injected in tests so nothing touches the network.
Opener = Callable[[str, float], _Reader]


class DownloadError(RuntimeError):
    """The artifact could not be obtained, or did not match its published digest."""


@dataclass(frozen=True)
class Checksum:
    """A digest published for one artifact, and where it came from."""

    algorithm: str
    value: str
    source: str

    def __post_init__(self) -> None:
        if self.algorithm not in {"sha256", "sha512"}:
            raise ValueError(f"unsupported checksum algorithm: {self.algorithm!r}")
        normalised = self.value.strip().lower()
        if not normalised:
            raise ValueError("checksum value must not be empty")
        if any(character not in _HEX for character in normalised):
            raise ValueError(f"checksum is not hexadecimal: {self.value!r}")
        object.__setattr__(self, "value", normalised)


def require_https(url: str) -> str:
    """Refuse anything that is not HTTPS.

    A digest check would catch a substituted binary only if the attacker could not also
    change the published one; the transport is the first place to say no.
    """
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise DownloadError(f"refusing a non-HTTPS download: {url!r}")
    if not parsed.netloc:
        raise DownloadError(f"refusing a URL with no host: {url!r}")
    return url


def digest_of(path: Path, algorithm: str = "sha256") -> str:
    """Hash a file already on disk, in chunks."""
    hasher = hashlib.new(algorithm)
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(_CHUNK), b""):
            hasher.update(block)
    return hasher.hexdigest()


def download(
    url: str,
    destination: Path,
    *,
    checksum: Checksum,
    opener: Opener | None = None,
    timeout: float = 300.0,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> Path:
    """Fetch ``url`` into ``destination``, keeping nothing that did not verify.

    The artifact appears at ``destination`` only when its digest matches. Every failure
    path deletes the partial file, so a later run cannot find one and treat it as real.
    """
    require_https(url)
    destination = destination.expanduser()
    destination.parent.mkdir(parents=True, exist_ok=True)

    # A dot-prefixed sibling: an interrupted download is never the artifact's name.
    temporary = destination.with_name("." + destination.name + ".part")
    hasher = hashlib.new(checksum.algorithm)
    written = 0

    open_url = opener or _default_opener
    try:
        response = open_url(url, timeout)
        with temporary.open("wb") as handle:
            while True:
                block = response.read(_CHUNK)
                if not block:
                    break
                written += len(block)
                if written > max_bytes:
                    raise DownloadError(
                        f"{url} exceeded the {max_bytes} byte limit; the download was "
                        f"abandoned and nothing was installed"
                    )
                hasher.update(block)
                handle.write(block)
    except DownloadError:
        _discard(temporary)
        raise
    except (OSError, urllib.error.URLError) as exc:
        _discard(temporary)
        raise DownloadError(f"download failed: {exc}") from exc

    actual = hasher.hexdigest()
    if actual != checksum.value:
        _discard(temporary)
        raise DownloadError(
            f"checksum mismatch for {url}: expected {checksum.algorithm} "
            f"{checksum.value} ({checksum.source}), computed {actual}. Nothing was kept."
        )

    temporary.replace(destination)
    return destination


def parse_checksum_file(text: str, asset_name: str, *, source: str) -> Checksum:
    """Read one asset's digest out of a published checksums file.

    Accepts the two forms projects publish: ``"<hex>  <filename>"`` and
    ``"<filename>: <hex>"``. A file that does not name the asset raises rather than
    returning nothing: continuing without a digest would install an unverified binary.
    """
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        candidate, value = _split_entry(stripped)
        if candidate is None or Path(candidate).name != asset_name:
            continue
        algorithm = "sha512" if len(value) == 128 else "sha256"
        return Checksum(algorithm=algorithm, value=value, source=source)

    raise DownloadError(
        f"{source} does not list a checksum for {asset_name!r}. Refusing to install an "
        f"artifact whose digest is unknown."
    )


def _split_entry(line: str) -> tuple[str | None, str]:
    """Split one line into (asset name, hex digest), or (None, "") if unreadable."""
    if ":" in line:
        left, _, right = line.partition(":")
        left, right = left.strip(), right.strip()
        # Either "<name>: <hex>" or "<hex>: <name>"; the hex side is the long one.
        if _looks_like_hex(left):
            return right, left
        return left, right
    parts = line.split()
    if len(parts) < 2:
        return None, ""
    # "<hex>  <filename>", with an optional leading "*" for binary mode.
    return parts[-1].lstrip("*"), parts[0]


def _looks_like_hex(value: str) -> bool:
    return (
        bool(value) and len(value) >= 32 and all(character in _HEX for character in value.lower())
    )


def _discard(path: Path) -> None:
    with contextlib.suppress(OSError):
        path.unlink()


def _default_opener(url: str, timeout: float) -> Any:
    request = urllib.request.Request(url, headers={"User-Agent": "SecuriON"})
    return urllib.request.urlopen(request, timeout=timeout)


__all__ = [
    "Checksum",
    "DownloadError",
    "digest_of",
    "download",
    "parse_checksum_file",
    "require_https",
]
