"""Exit-code contract (CLI_AND_DATA_CONTRACTS.md section 2)."""

from __future__ import annotations

from enum import IntEnum


class ExitCode(IntEnum):
    """Process exit codes. Documented in ``securion --help``."""

    OK = 0
    """Completed; no confirmed findings. Does not mean the target is secure."""

    FINDINGS = 1
    """One or more findings were produced."""

    INVALID_INPUT = 2
    """Invalid arguments, configuration or scope."""

    MISSING_DEPENDENCY = 3
    """Required dependency missing, unsupported environment, or not implemented."""

    ENGINE_ERROR = 4
    """Scanner execution error or incomplete run."""

    CANCELLED = 5
    """Interrupted or cancelled by the user."""

    INTERNAL_ERROR = 6
    """Unexpected internal error."""


EXIT_CODE_HELP = """
Exit codes
----------
0  Completed; no confirmed findings (this does not mean the target is secure).
1  One or more findings were produced.
2  Invalid arguments, configuration, or scope.
3  Required dependency missing, unsupported environment, or not implemented.
4  Scanner execution error or incomplete run.
5  Interrupted or cancelled.
6  Internal error.
""".strip()
