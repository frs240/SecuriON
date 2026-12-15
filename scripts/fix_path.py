"""Put the per-user Scripts directory on PATH, so `securion` is a recognised command.

Why this exists: on Windows, `pip install` for a Python whose site-packages is not
writable puts console scripts in a **per-user** directory —
`%APPDATA%\\Python\\Python3XX\\Scripts` — and that directory is not on `PATH`. pip says so
in a warning that is easy to scroll past, and the result is `securion is not recognized`
on the very next line, with a perfectly good install on disk.

`python -m securion` already works and needs no change. This script is for people who
want the short command, and it is deliberately small: one key, one value, then it says
what to do next.

Run with the interpreter that has SecuriON installed:

    python scripts/fix_path.py            # show what would change
    python scripts/fix_path.py --apply    # change it

It only ever touches the *user* `PATH` (HKCU), never the machine-wide one, and it never
needs administrator rights. Reversible: remove the entry in "Edit environment variables
for your account".
"""

from __future__ import annotations

import argparse
import os
import sys
import sysconfig
from pathlib import Path


def per_user_scripts_dir() -> str | None:
    """The directory pip reports as "not on PATH" for a user install."""
    scheme = "nt_user" if os.name == "nt" else "posix_user"
    try:
        return sysconfig.get_path("scripts", scheme=scheme)
    except (KeyError, OSError):
        return None


def already_on_path(directory: str) -> bool:
    entries = os.environ.get("PATH", "").split(os.pathsep)
    return any(
        entry and os.path.normcase(entry.rstrip("\\/")) == os.path.normcase(directory.rstrip("\\/"))
        for entry in entries
    )


def apply_windows(directory: str) -> None:
    import winreg

    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment", 0, winreg.KEY_ALL_ACCESS) as key:
        try:
            current, kind = winreg.QueryValueEx(key, "Path")
        except FileNotFoundError:
            current, kind = "", winreg.REG_EXPAND_SZ
        if directory.lower() in current.lower():
            print(f"Already present in the user PATH: {directory}")
            return
        updated = (current.rstrip(";") + ";" + directory) if current else directory
        winreg.SetValueEx(key, "Path", 0, kind, updated)
    print(f"Added to the user PATH: {directory}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--apply",
        action="store_true",
        help="Actually change the environment. Without this, only report.",
    )
    args = parser.parse_args(argv)

    directory = per_user_scripts_dir()
    if not directory:
        print("This Python does not report a per-user scripts directory.")
        print("Use `python -m securion` instead; it needs no PATH change.")
        return 2

    if not Path(directory).is_dir():
        print(f"Nothing at {directory}")
        print("It appears `pip install` used a different destination. The install line")
        print("that warned about PATH names the right directory; use that one.")
        print("Or use `python -m securion`, which needs no PATH change.")
        return 2

    print(f"Scripts directory: {directory}")
    if already_on_path(directory):
        print("It is already on PATH. If `securion` still fails, this terminal was")
        print("started before the change: close it and open a new one.")
        return 0

    if not args.apply:
        print()
        print("Not on PATH. Re-run with --apply to add it:")
        print("    python scripts/fix_path.py --apply")
        return 1

    if os.name == "nt":
        apply_windows(directory)
    else:
        print("On this platform the shell owns PATH. Add this line to your shell profile:")
        print(f'    export PATH="{directory}:$PATH"')
        return 0

    print()
    print("Close every terminal and open a new one, then check:")
    print("    securion --version")
    print()
    print("Windows gives each process the PATH it had when it started, so a terminal")
    print("that is already open keeps the old one — including the one you ran this in.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
