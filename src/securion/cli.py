"""SecuriON console entry point.

The process exit code is part of the documented contract, so this wrapper is
deliberately explicit about how Click's two modes behave:

- With ``standalone_mode=True`` Click prints its own usage errors and calls
  ``sys.exit`` with the right code. Letting it do that is the only way to get Click's
  own semantics — a usage error is exit 2, and ``ctx.exit(3)`` from a command is 3.
  Calling ``app(standalone_mode=False)`` instead *returns* the code, and a wrapper that
  ignores the return value turns every failure into exit 0.
- Anything that still escapes is mapped to the documented codes, so a bug in a command
  is an internal error (6) rather than a traceback with exit 1.
"""

from __future__ import annotations

import sys

import click

from securion.core.exit_codes import ExitCode
from securion.main import app

__all__ = ["app", "main"]


def main(argv: list[str] | None = None) -> int:
    """Run the CLI, returning the documented exit code."""
    try:
        app(args=argv, standalone_mode=True)
    except SystemExit as exc:
        # Click and Typer both leave through here. `None` means success.
        return int(exc.code) if exc.code is not None else 0
    except click.ClickException as exc:
        # Only reachable if a command raises one outside Click's handling.
        exc.show()
        return int(exc.exit_code)
    except KeyboardInterrupt:
        return int(ExitCode.CANCELLED)
    except Exception:  # noqa: BLE001 - a bug must not masquerade as a normal failure
        import traceback

        traceback.print_exc()
        return int(ExitCode.INTERNAL_ERROR)
    return int(ExitCode.OK)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())