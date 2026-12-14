"""The process exit code is part of the contract, so it is tested as a process.

`runner.invoke()` reads the Typer exception and never exercises `cli.main`, which is
what `python -m securion` and the console script actually call. A wrapper that drops
the return value turns every failure into exit 0, and no in-process test would see it.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


def run_module(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "securion", *args],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=ROOT,
        check=False,
    )


class TestProcessExitCodes:
    def test_version_exits_zero(self) -> None:
        completed = run_module("--version")
        assert completed.returncode == 0
        assert "securion" in completed.stdout.lower()

    def test_help_exits_zero(self) -> None:
        assert run_module("--help").returncode == 0

    def test_unknown_command_exits_two(self) -> None:
        """Click reports a usage error as exit 2; the wrapper must not swallow it."""
        assert run_module("definitely-not-a-command").returncode == 2

    @pytest.mark.parametrize(
        "args",
        [
            ("api", "scan", "--base-url", "http://127.0.0.1:8000"),
            ("mobile", "runtime", "--package", "com.example.app"),
        ],
    )
    def test_not_implemented_exits_three(self, args: tuple[str, ...]) -> None:
        """Exit 0 would read as success to a pipeline. NOT IMPLEMENTED must not."""
        completed = run_module(*args)
        assert completed.returncode == 3, (completed.stdout, completed.stderr)

        # A narrow terminal wraps the phrase across lines, so compare on collapsed
        # whitespace: the message is what matters, not where the wrap falls.
        assert "NOT IMPLEMENTED" in " ".join(completed.stdout.upper().split())

    def test_missing_required_option_exits_two(self, tmp_path: Path) -> None:
        completed = subprocess.run(
            [sys.executable, "-m", "securion", "config", "validate"],
            capture_output=True,
            text=True,
            timeout=120,
            cwd=ROOT,
            check=False,
        )
        assert completed.returncode == 2

    def test_every_direct_import_is_a_declared_dependency(self) -> None:
        """A transitive dependency can vanish when its parent changes its pinning.

        `securion.cli` imports `click` for exit-code handling. It worked only because
        typer depends on click; a wheel installed with its declared dependencies alone
        failed with `ModuleNotFoundError: No module named 'click'`.
        """
        import ast
        import sys
        import tomllib

        project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        declared = {
            name.split(">")[0].split("<")[0].split("=")[0].split("[")[0].strip().lower()
            for name in project["dependencies"]
        }
        # An optional extra may be imported inside a guarded block, which is how PDF and
        # the defensive XML parser are wired: absent them, the feature degrades with a
        # message instead of failing at import.
        optional = {
            name.split(">")[0].split("<")[0].split("=")[0].split("[")[0].strip().lower()
            for group in (project.get("optional-dependencies") or {}).values()
            for name in group
        }
        # Import name -> distribution name, where they differ.
        renames = {
            "yaml": "pyyaml",
            "pydantic_core": "pydantic",
            "fpdf": "fpdf2",
            "defusedxml": "defusedxml",
        }

        offenders: set[str] = set()
        for path in (ROOT / "src" / "securion").rglob("*.py"):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                    names = [node.module]
                else:
                    continue
                for name in names:
                    top = name.split(".")[0]
                    if top in sys.stdlib_module_names or top == "securion":
                        continue
                    distribution = renames.get(top, top).lower()
                    if distribution not in declared | optional:
                        offenders.add(f"{path.name}: {top}")

        assert not offenders, (
            "undeclared direct imports (neither a dependency nor an extra): "
            + ", ".join(sorted(offenders))
        )

    def test_stdout_stays_parseable_json(self, tmp_path: Path) -> None:
        """Logs go to stderr, so `| jq` works."""
        import json

        project = tmp_path / "p"
        (project / "src").mkdir(parents=True)
        (project / "src" / "app.py").write_text("TOKEN = 'x'\n", encoding="utf-8")

        completed = subprocess.run(
            [
                sys.executable,
                "-m",
                "securion",
                "code",
                "scan",
                "--path",
                str(project),
                "--data-dir",
                str(tmp_path / "data"),
                "--checks",
                "secrets",
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            timeout=180,
            cwd=ROOT,
            check=False,
        )

        payload = json.loads(completed.stdout)
        assert payload["schema_version"]
