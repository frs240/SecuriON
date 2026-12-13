"""Allow `python -m securion`, so the CLI works without the console script on PATH."""

from __future__ import annotations

import sys

from securion.cli import main

if __name__ == "__main__":
    sys.exit(main())
