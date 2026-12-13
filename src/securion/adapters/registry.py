"""Adapter registry (ARCHITECTURE.md section 2, port and adapter boundaries).

The orchestrator asks the registry for adapters; it never imports an engine
module directly.
"""

from __future__ import annotations

from collections.abc import Callable, Iterator

from securion.adapters.base import Adapter, Availability


class UnknownAdapterError(KeyError):
    """No adapter is registered under the requested id."""


class AdapterRegistry:
    """Holds adapter classes and resolves them by id or target type."""

    def __init__(self) -> None:
        self._classes: dict[str, type[Adapter]] = {}

    def register(self, adapter_class: type[Adapter]) -> None:
        """Register an adapter class under its descriptor's id."""
        adapter_id = adapter_class.describe().adapter_id
        if adapter_id in self._classes:
            raise ValueError(f"adapter already registered: {adapter_id}")
        self._classes[adapter_id] = adapter_class

    def register_all(self, classes: list[type[Adapter]]) -> None:
        for adapter_class in classes:
            self.register(adapter_class)

    def get(self, adapter_id: str) -> type[Adapter]:
        try:
            return self._classes[adapter_id]
        except KeyError:
            known = ", ".join(sorted(self._classes)) or "none"
            raise UnknownAdapterError(
                f"unknown adapter {adapter_id!r}; registered adapters: {known}"
            ) from None

    def instantiate(self, adapter_id: str) -> Adapter:
        return self.get(adapter_id)()

    def ids(self) -> list[str]:
        return sorted(self._classes)

    def for_target_type(self, target_type: str) -> list[str]:
        return sorted(
            adapter_id
            for adapter_id, adapter_class in self._classes.items()
            if target_type in adapter_class.describe().target_types
        )

    def for_capability(self, capability: str) -> list[str]:
        return sorted(
            adapter_id
            for adapter_id, adapter_class in self._classes.items()
            if capability in {c.value for c in adapter_class.describe().capabilities}
        )

    def availability_report(self) -> dict[str, Availability]:
        """Check every adapter without running a scan.

        A missing engine is reported as unavailable with a reason; it never
        raises and never produces a passing entry.
        """
        report: dict[str, Availability] = {}
        for adapter_id in self.ids():
            try:
                report[adapter_id] = self.instantiate(adapter_id).check_availability()
            except Exception as exc:
                report[adapter_id] = Availability.unavailable(
                    f"availability check failed: {type(exc).__name__}: {exc}"
                )
        return report

    def __contains__(self, adapter_id: object) -> bool:
        return adapter_id in self._classes

    def __iter__(self) -> Iterator[str]:
        return iter(self.ids())

    def __len__(self) -> int:
        return len(self._classes)


def build_default_registry() -> AdapterRegistry:
    """Registry with every adapter SecuriON currently ships.

    Adapters are registered lazily by import so a missing optional dependency
    disables one engine instead of breaking the CLI.
    """
    registry = AdapterRegistry()
    for loader in _ADAPTER_LOADERS:
        adapter_class = loader()
        if adapter_class is not None:
            registry.register(adapter_class)
    return registry


def _load(module: str, name: str) -> Callable[[], type[Adapter] | None]:
    def loader() -> type[Adapter] | None:
        try:
            imported = __import__(module, fromlist=[name])
        except ImportError:
            return None
        return getattr(imported, name)  # type: ignore[no-any-return]

    return loader


#: (module, class name) for each shipped adapter.
_ADAPTER_LOADERS: tuple[Callable[[], type[Adapter] | None], ...] = (
    _load("securion.adapters.semgrep", "SemgrepAdapter"),
    _load("securion.adapters.secrets", "SecretsAdapter"),
    _load("securion.adapters.pip_audit", "PipAuditAdapter"),
    _load("securion.adapters.web_passive", "WebPassiveAdapter"),
    _load("securion.adapters.android_manifest", "AndroidManifestAdapter"),
    _load("securion.adapters.android_source", "AndroidSourceAdapter"),
    _load("securion.adapters.mobsf", "MobsfAdapter"),
    _load("securion.adapters.zap", "ZapAdapter"),
)
