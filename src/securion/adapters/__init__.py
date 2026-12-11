"""Scanner adapters behind a typed interface."""

from securion.adapters.base import (
    Adapter,
    AdapterCapability,
    AdapterConfigError,
    AdapterDescriptor,
    AdapterResult,
    Availability,
)
from securion.adapters.registry import (
    AdapterRegistry,
    UnknownAdapterError,
    build_default_registry,
)

__all__ = [
    "Adapter",
    "AdapterCapability",
    "AdapterConfigError",
    "AdapterDescriptor",
    "AdapterRegistry",
    "AdapterResult",
    "Availability",
    "UnknownAdapterError",
    "build_default_registry",
]
