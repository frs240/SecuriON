"""Local setup registry (V2.1 §6).

Records what was detected or installed, so a later run can look in a known place first.
It is **advisory**: `securion.engines.detect` revalidates every recorded path, because
the user may have moved or removed the tool.

The schema deliberately has no field for a credential. An engine's API key belongs in
the user's environment or its own configuration; putting one here would make this file
a secret to protect, and it is only a cache of executable paths.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

_FILE_NAME = "engines.json"

#: The only keys `record` accepts. An unknown key is a TypeError rather than being
#: silently stored: a typo should not quietly become persisted state.
_ALLOWED_KEYS = frozenset(
    {"path", "version", "method", "source", "verified", "scope", "checked_at", "adapter_version"}
)


class SetupRegistry:
    """A small JSON file in the data directory. Corrupt content reads as empty."""

    def __init__(self, data_dir: Path) -> None:
        self._path = data_dir / _FILE_NAME
        self._entries: dict[str, dict[str, Any]] = self._load()

    # -- reads -------------------------------------------------------------

    def entries(self) -> dict[str, dict[str, Any]]:
        """All recorded engines, sorted by id for stable output."""
        return {key: dict(value) for key, value in sorted(self._entries.items())}

    def entry(self, engine_id: str) -> dict[str, Any]:
        return dict(self._entries.get(engine_id, {}))

    def path_for(self, engine_id: str) -> str | None:
        value = self._entries.get(engine_id, {}).get("path")
        return str(value) if value else None

    def hints(self) -> dict[str, str]:
        """Engine id → recorded path, for `detect` to try first."""
        return {
            engine_id: str(entry["path"])
            for engine_id, entry in sorted(self._entries.items())
            if entry.get("path")
        }

    # -- writes ------------------------------------------------------------

    def record(self, engine_id: str, **fields: Any) -> None:
        unknown = set(fields) - _ALLOWED_KEYS
        if unknown:
            raise TypeError(
                f"unknown registry field(s) for {engine_id!r}: {', '.join(sorted(unknown))}. "
                f"Allowed: {', '.join(sorted(_ALLOWED_KEYS))}."
            )
        self._entries[engine_id] = {
            key: value for key, value in fields.items() if value is not None
        }
        self._save()

    def forget(self, engine_id: str) -> None:
        if self._entries.pop(engine_id, None) is not None:
            self._save()

    # -- storage -----------------------------------------------------------

    def _load(self) -> dict[str, dict[str, Any]]:
        if not self._path.is_file():
            return {}
        try:
            payload = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            # A corrupt cache must not stop the CLI. Detection falls back to PATH.
            return {}
        engines = payload.get("engines") if isinstance(payload, dict) else None
        if not isinstance(engines, dict):
            return {}
        return {str(key): dict(value) for key, value in engines.items() if isinstance(value, dict)}

    def _save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "schema_version": 1,
            "engines": dict(sorted(self._entries.items())),
        }
        self._path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")


__all__ = ["SetupRegistry"]
