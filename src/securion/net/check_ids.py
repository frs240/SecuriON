"""Check identifiers shared between the runner, the adapters and coverage accounting.

Kept in a leaf module with no imports of its own so `checks.py` and `web_checks.py` can
both read it without a cycle: `web_checks` imports from `checks` for its helpers, so
`checks` importing from `web_checks` would be circular.
"""

from __future__ import annotations

#: Checks contributed by the extended module (WEB-A, WEB-D, WEB-G).
EXTRA_CHECK_IDS: tuple[str, ...] = (
    "http.mixed-content",
    "http.directory-listing",
    "http.exposed-configuration",
    "http.default-credential-hint",
    "http.password-over-http",
    "http.csrf-token-absent",
    "http.cache-control-authenticated",
    "http.cookie-host-prefix",
    "http.inline-event-handlers",
    "http.sniffable-json",
)

__all__ = ["EXTRA_CHECK_IDS"]
