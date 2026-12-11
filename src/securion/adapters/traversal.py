"""Safe directory traversal for local analysis adapters.

Every adapter that reads a user-supplied tree shares these rules
(THREAT_MODEL_AND_SAFETY.md section 3, "Malicious source/archive/APK"):

- Size limits, so one huge file cannot exhaust memory.
- Binary files are skipped by content sniff, not by extension alone.
- Symlinks are not followed, so a link cannot lead the scan out of the tree.
- Ignored directories are pruned rather than filtered after the fact.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

#: Directories never worth scanning: vendored code, build output, VCS internals.
DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "__pycache__",
        "node_modules",
        "vendor",
        "venv",
        ".venv",
        "env",
        "dist",
        "build",
        "target",
        "bin",
        "obj",
        ".gradle",
        ".idea",
        ".vscode",
        "coverage",
        "htmlcov",
    }
)

#: Extensions that are text for our purposes. An allowlist rather than a
#: denylist, because the interesting content is source and configuration.
DEFAULT_TEXT_SUFFIXES: frozenset[str] = frozenset(
    {
        ".py",
        ".pyi",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".java",
        ".kt",
        ".kts",
        ".scala",
        ".groovy",
        ".go",
        ".rs",
        ".rb",
        ".php",
        ".cs",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".cc",
        ".swift",
        ".m",
        ".mm",
        ".dart",
        ".lua",
        ".pl",
        ".sh",
        ".bash",
        ".zsh",
        ".ps1",
        ".bat",
        ".cmd",
        ".sql",
        ".graphql",
        ".proto",
        ".html",
        ".htm",
        ".xhtml",
        ".vue",
        ".svelte",
        ".ejs",
        ".jinja",
        ".j2",
        ".css",
        ".scss",
        ".sass",
        ".less",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".properties",
        ".env",
        ".txt",
        ".md",
        ".rst",
        ".xml",
        ".plist",
        ".gradle",
        ".tf",
        ".tfvars",
        ".pem",
        ".key",
        ".crt",
        ".cer",
        ".p12",
        ".jks",
        ".keystore",
        ".dockerfile",
        ".gitignore",
        ".editorconfig",
        ".npmrc",
        ".htaccess",
    }
)

#: Extensionless files that still matter.
DEFAULT_TEXT_NAMES: frozenset[str] = frozenset(
    {
        "Dockerfile",
        "Makefile",
        "Jenkinsfile",
        ".env",
        ".env.local",
        ".gitignore",
        ".htaccess",
        ".npmrc",
        "gradlew",
        "requirements.txt",
        "Pipfile",
        "Gemfile",
    }
)

_BINARY_SNIFF_BYTES = 4096


@dataclass
class ScanTarget:
    """One text file selected for analysis."""

    absolute: Path
    relative: str
    size: int


@dataclass
class TraversalReport:
    """Files selected plus an honest record of what was left out."""

    targets: list[ScanTarget] = field(default_factory=list)
    skipped_files: list[str] = field(default_factory=list)
    skipped_reasons: dict[str, str] = field(default_factory=dict)

    def total_bytes(self) -> int:
        return sum(t.size for t in self.targets)


def is_probably_binary(path: Path, *, sniff: int = _BINARY_SNIFF_BYTES) -> bool:
    """Detect binary content by inspecting bytes, not by trusting the extension."""
    try:
        with path.open("rb") as handle:
            chunk = handle.read(sniff)
    except OSError:
        return True
    if not chunk:
        return False
    if b"\x00" in chunk:
        return True
    printable = sum(1 for byte in chunk if 32 <= byte < 127 or byte in (9, 10, 13, 12, 8, 27))
    return (printable / len(chunk)) < 0.85


def is_text_candidate(name: str) -> bool:
    lowered = name.lower()
    if "." not in lowered:
        return name in DEFAULT_TEXT_NAMES or lowered in {n.lower() for n in DEFAULT_TEXT_NAMES}
    suffix = lowered[lowered.rindex(".") :]
    return suffix in DEFAULT_TEXT_SUFFIXES or lowered in {n.lower() for n in DEFAULT_TEXT_NAMES}


def iter_files(
    root: Path,
    *,
    ignored_dirs: frozenset[str] = DEFAULT_IGNORED_DIRS,
    max_file_bytes: int = 2 * 1024 * 1024,
    max_files: int = 20_000,
    text_only: bool = True,
) -> Iterator[ScanTarget | tuple[str, str]]:
    """Yield :class:`ScanTarget` for selected files and ``(relative, reason)`` for skips.

    A link is never followed: ``os.walk(followlinks=False)`` plus an explicit
    symlink check, because on Windows a junction can still be traversed.
    """
    root = root.resolve()
    seen = 0
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in dirnames if d not in ignored_dirs]
        current_path = Path(current)
        for filename in filenames:
            if seen >= max_files:
                yield (str(current_path / filename), f"file limit reached ({max_files})")
                continue
            path = current_path / filename
            try:
                relative = path.relative_to(root).as_posix()
            except ValueError:
                yield (filename, "outside the scan root")
                continue

            if path.is_symlink():
                yield (relative, "symlink not followed")
                continue

            try:
                stat = path.stat()
            except OSError as exc:
                yield (relative, f"unreadable: {exc.strerror or exc}")
                continue
            if not path.is_file():
                continue
            if stat.st_size > max_file_bytes:
                yield (relative, f"larger than {max_file_bytes} bytes")
                continue
            if text_only and not is_text_candidate(filename):
                yield (relative, "extension not in the text allowlist")
                continue
            if text_only and is_probably_binary(path):
                yield (relative, "binary content")
                continue

            seen += 1
            yield ScanTarget(absolute=path, relative=relative, size=stat.st_size)


def collect(
    root: Path,
    *,
    max_file_bytes: int = 2 * 1024 * 1024,
    max_files: int = 20_000,
    ignored_dirs: frozenset[str] = DEFAULT_IGNORED_DIRS,
) -> TraversalReport:
    report = TraversalReport()
    for item in iter_files(
        root,
        ignored_dirs=ignored_dirs,
        max_file_bytes=max_file_bytes,
        max_files=max_files,
    ):
        if isinstance(item, ScanTarget):
            report.targets.append(item)
        else:
            relative, reason = item
            report.skipped_files.append(relative)
            report.skipped_reasons[relative] = reason
    return report


def read_text_safely(path: Path, *, max_bytes: int | None = None) -> str | None:
    """Read a text file leniently, returning ``None`` when it cannot be read.

    Malformed bytes from an untrusted repository must not raise: they are replaced.
    """
    try:
        with path.open("rb") as handle:
            raw = handle.read(max_bytes) if max_bytes else handle.read()
    except OSError:
        return None
    return raw.decode("utf-8", errors="replace")
