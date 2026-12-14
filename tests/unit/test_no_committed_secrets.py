"""No file in the repository may contain a credential-shaped literal.

GitHub push protection rejected this repository's first push because two test files held
a complete Slack token and a complete AWS key id. The fix is not a `.gitignore` entry —
the files must be shared — it is to assemble the value from fragments, so the literal a
scanner matches never appears in the file.

This test runs the same shapes GitHub checks, over every file that will be pushed. It is
deliberately stricter than the workflow's `git grep`, which only looks in `src/`: a
fixture is exactly where these strings used to hide.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]

#: File types worth scanning. Binary assets are skipped by the suffix filter below.
_TEXT_SUFFIXES = frozenset(
    {".py", ".md", ".yaml", ".yml", ".json", ".toml", ".cfg", ".ini", ".txt", ".sh"}
)

#: Directories that are not part of the pushed tree, or are generated.
_SKIP_DIRECTORIES = frozenset(
    {
        ".git",
        ".venv",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        "securion-blueprint",  # the specification bundle, not part of the package
    }
)

#: The shapes GitHub's push protection matched, plus the ones this project detects.
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Slack token", re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b")),
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Stripe live key", re.compile(r"\bsk_live_[A-Za-z0-9]{16,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |DSA |EC |OPENSSH )?PRIVATE KEY-----")),
)

#: Files that must mention the patterns themselves — the detector's source, this test,
#: and the redaction rules. Listing them keeps the allowlist explicit and reviewable
#: rather than a blanket exclusion.
_ALLOWED = frozenset(
    {
        "src/securion/adapters/secrets.py",
        "src/securion/evidence/redact.py",
        "tests/unit/test_no_committed_secrets.py",
        ".github/workflows/ci.yml",
    }
)


def _files_to_scan() -> list[Path]:
    found: list[Path] = []
    for path in ROOT.rglob("*"):
        if not path.is_file() or path.suffix not in _TEXT_SUFFIXES:
            continue
        relative = path.relative_to(ROOT)
        if any(part in _SKIP_DIRECTORIES for part in relative.parts):
            continue
        found.append(path)
    return found


class TestNoCredentialLiterals:
    @pytest.mark.parametrize(("name", "pattern"), _PATTERNS, ids=[p[0] for p in _PATTERNS])
    def test_no_file_matches(self, name: str, pattern: re.Pattern[str]) -> None:
        offenders: list[str] = []
        for path in _files_to_scan():
            relative = path.relative_to(ROOT).as_posix()
            if relative in _ALLOWED:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if pattern.search(text):
                offenders.append(relative)

        assert not offenders, f"{name} literal found in: {', '.join(sorted(offenders))}"

    def test_the_patterns_actually_match_a_real_shape(self) -> None:
        """A scanner with a broken regex passes this suite for the wrong reason."""
        from tests.fixtures.fake_credentials import (
            FAKE_AWS_KEY,
            FAKE_GITHUB_TOKEN,
            FAKE_PRIVATE_KEY,
            FAKE_SLACK_TOKEN,
            FAKE_STRIPE_KEY,
        )

        samples = {
            "Slack token": FAKE_SLACK_TOKEN,
            "GitHub token": FAKE_GITHUB_TOKEN,
            "AWS access key": FAKE_AWS_KEY,
            "Stripe live key": FAKE_STRIPE_KEY,
            "Private key block": FAKE_PRIVATE_KEY,
        }
        by_name = dict(_PATTERNS)
        for name, value in samples.items():
            assert by_name[name].search(value), f"{name} pattern does not match its own fixture"

    def test_the_fixture_module_is_not_itself_a_literal(self) -> None:
        """The fragments must stay fragments; assembling them inline would defeat this."""
        text = (ROOT / "tests/fixtures/fake_credentials.py").read_text(encoding="utf-8")

        for _, pattern in _PATTERNS:
            assert not pattern.search(text)
