"""Check the repository for credential-shaped literals before pushing.

GitHub push protection rejects a push over a secret anywhere in history, so finding
one locally is far better than discovering it from a rejected push. This scans every
commit and every blob, not only the working tree, because a literal removed from the
tip still lives in the commit that introduced it.

Usage:
    python scripts/check_push_safety.py            # exits 1 if anything matches

The allowlist is the files that name these shapes on purpose: the detector, the
redaction rules, the guard test and the CI workflow.
"""

from __future__ import annotations

import re
import subprocess
import sys

#: The shapes GitHub push protection matches. Kept free of `\b` and of a leading "-":
#: `git grep -E` reads a pattern that begins with a dash as an option, and word
#: boundaries are not portable across its builds. None is needed — these prefixes are
#: distinctive enough that an adjacent word boundary adds nothing.
PATTERNS: tuple[tuple[str, str], ...] = (
    ("Slack token", r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    ("GitHub token", r"(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}"),
    ("AWS access key", r"(AKIA|ASIA)[0-9A-Z]{16}"),
    ("Stripe live key", r"sk_live_[A-Za-z0-9]{16,}"),
    ("Private key block", r"BEGIN (RSA |DSA |EC |OPENSSH )?PRIVATE KEY"),
)

ALLOWED = frozenset(
    {
        "src/securion/adapters/secrets.py",
        "src/securion/evidence/redact.py",
        "tests/unit/test_no_committed_secrets.py",
        ".github/workflows/ci.yml",
    }
)


def _git(*args: str) -> str:
    """Run git and decode its output, replacing anything undecodable.

    `errors="replace"` matters: a blob can be a binary asset, and a strict decode
    raises instead of letting the scan continue. A replacement character cannot
    introduce a false match on these patterns.
    """
    completed = subprocess.run(
        ["git", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    return completed.stdout or ""


def offending_commits() -> list[tuple[str, str, str]]:
    """(commit, path:line, text) for every match that is not on the allowlist.

    One pattern per `git grep` call. Passing them together through a file looked
    tidier and silently matched nothing: a single unsupported construct makes git exit
    128, and an exit code nobody checks reads exactly like a clean result. That is the
    failure this script exists to catch elsewhere, so it is not repeated here.
    """
    offenders: list[tuple[str, str, str]] = []
    commits = _git("rev-list", "--all").split()

    for _, pattern in PATTERNS:
        for commit in commits:
            completed = subprocess.run(
                ["git", "grep", "-nE", "-e", pattern, commit, "--", "."],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            if completed.returncode not in (0, 1):
                raise RuntimeError(
                    f"git grep failed for pattern {pattern!r}: {completed.stderr.strip()}"
                )
            for line in completed.stdout.splitlines():
                _, _, rest = line.partition(":")
                path, _, tail = rest.rpartition(":")
                line_number, _, text = tail.partition(":")
                path = path.strip()
                if path in ALLOWED:
                    continue
                offenders.append((commit[:12], f"{path}:{line_number}", text.strip()[:120]))
    return offenders


def offending_blobs() -> list[str]:
    """Blob ids whose content matches, including blobs no branch reaches.

    Worth reporting separately: a rewritten history can leave an old blob in the object
    store, and a push that includes it is rejected even though no branch shows it.
    """
    combined = "|".join(f"(?:{pattern})" for _, pattern in PATTERNS)
    regex = re.compile(combined)
    found: list[str] = []
    for line in _git("rev-list", "--objects", "--all").splitlines():
        oid = line.split()[0]
        if _git("cat-file", "-t", oid).strip() != "blob":
            continue
        if regex.search(_git("cat-file", "-p", oid)):
            found.append(oid[:12])
    return found


def main() -> int:
    blobs = offending_blobs()
    commits = offending_commits()

    if not blobs and not commits:
        print("Clean: no credential-shaped literal in any commit or blob.")
        return 0

    print("Push would be rejected. Found credential-shaped literals:\n")
    for commit, path, text in commits[:20]:
        print(f"  {commit}  {path}: {text}")
    if blobs:
        print(f"\n  {len(blobs)} blob(s) match, including unreachable ones.")
    print(
        "\nFix by removing the literal from the source and rewriting history, or by "
        "using the unblock URL GitHub's push protection printed."
    )
    return 1


if __name__ == "__main__":
    sys.exit(main())
