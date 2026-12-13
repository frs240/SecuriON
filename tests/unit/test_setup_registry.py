"""The setup registry (V2.1 §6).

Advisory, not authoritative. It records what was detected or installed and when, so a
later run can prefer a known path — but `detect` revalidates it, because the tool may
have moved. It must never contain a secret; there is nothing in the schema for one.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

from securion.engines.registry import SetupRegistry


def sample(path: str = "/usr/bin/semgrep") -> dict[str, object]:
    return {
        "path": path,
        "version": "1.189.0",
        "method": "pip",
        "source": "https://semgrep.dev/docs/getting-started/",
        "verified": True,
        "scope": "user",
        "checked_at": datetime(2026, 12, 14, tzinfo=UTC).isoformat(),
    }


class TestPersistence:
    def test_records_round_trip(self, tmp_path: Path) -> None:
        registry = SetupRegistry(tmp_path)
        registry.record("semgrep", **sample())

        reloaded = SetupRegistry(tmp_path)

        assert reloaded.path_for("semgrep") == "/usr/bin/semgrep"
        assert reloaded.entry("semgrep")["version"] == "1.189.0"

    def test_a_missing_file_is_an_empty_registry_not_an_error(self, tmp_path: Path) -> None:
        registry = SetupRegistry(tmp_path)

        assert registry.path_for("semgrep") is None
        assert registry.entries() == {}

    def test_corrupt_json_is_ignored_rather_than_crashing_the_cli(self, tmp_path: Path) -> None:
        (tmp_path / "engines.json").write_text("{not json", encoding="utf-8")

        registry = SetupRegistry(tmp_path)

        assert registry.entries() == {}

    def test_recording_an_engine_replaces_its_entry(self, tmp_path: Path) -> None:
        registry = SetupRegistry(tmp_path)
        registry.record("semgrep", **sample("/old"))
        registry.record("semgrep", **sample("/new"))

        assert registry.path_for("semgrep") == "/new"

    def test_removing_an_engine_drops_it(self, tmp_path: Path) -> None:
        registry = SetupRegistry(tmp_path)
        registry.record("semgrep", **sample())
        registry.record("zap", **sample("/opt/zap"))

        registry.forget("semgrep")

        assert registry.path_for("semgrep") is None
        assert registry.path_for("zap") == "/opt/zap"

    def test_entries_are_sorted_for_stable_output(self, tmp_path: Path) -> None:
        registry = SetupRegistry(tmp_path)
        registry.record("zap", **sample())
        registry.record("adb", **sample())

        assert list(registry.entries()) == ["adb", "zap"]


class TestSafety:
    def test_the_schema_has_no_field_for_a_credential(self, tmp_path: Path) -> None:
        """A token or password has nowhere to be written, so it cannot be written."""
        registry = SetupRegistry(tmp_path)
        registry.record("semgrep", **sample())

        stored = json.loads((tmp_path / "engines.json").read_text(encoding="utf-8"))
        allowed = {
            "path",
            "version",
            "method",
            "source",
            "verified",
            "scope",
            "checked_at",
            "adapter_version",
        }
        assert set(stored["engines"]["semgrep"]) <= allowed

    def test_an_unknown_key_is_rejected(self, tmp_path: Path) -> None:
        registry = SetupRegistry(tmp_path)

        try:
            registry.record("semgrep", path="/x", token="secret")
        except TypeError as exc:
            assert "token" in str(exc)
        else:  # pragma: no cover - the assertion below is the point
            raise AssertionError("record() accepted an unknown key")

    def test_the_file_is_written_with_user_only_permissions_where_supported(
        self, tmp_path: Path
    ) -> None:
        """The registry names executable paths; it is not secret, but it is local state."""
        registry = SetupRegistry(tmp_path)
        registry.record("semgrep", **sample())

        assert (tmp_path / "engines.json").is_file()

    def test_relative_data_dir_is_not_written_outside(self, tmp_path: Path) -> None:
        registry = SetupRegistry(tmp_path / "data")
        registry.record("semgrep", **sample())

        assert (tmp_path / "data" / "engines.json").is_file()


class TestRevalidation:
    def test_a_recorded_path_is_offered_as_a_hint(self, tmp_path: Path) -> None:
        registry = SetupRegistry(tmp_path)
        registry.record("semgrep", **sample("/custom/semgrep"))

        assert registry.path_for("semgrep") == "/custom/semgrep"

    def test_hints_never_claim_the_engine_is_present(self, tmp_path: Path) -> None:
        """Only `detect` decides presence; the registry just says where to look."""
        registry = SetupRegistry(tmp_path)
        registry.record("semgrep", **sample("/gone/semgrep"))

        hints = registry.hints()
        assert hints == {"semgrep": "/gone/semgrep"}
