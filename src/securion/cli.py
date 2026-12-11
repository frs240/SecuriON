"""SecuriON console entry point."""

from __future__ import annotations

import sys

from securion.main import app

__all__ = ["app", "main"]


def main(argv: list[str] | None = None) -> int:
    """Run the CLI, returning the documented exit code."""
    try:
        app(args=argv, standalone_mode=False)
    except SystemExit as exc:  # pragma: no cover - Typer opt-out path
        return int(exc.code or 0)
    except KeyboardInterrupt:
        return 5
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
