"""A scope file written from the menu, with the operator's answers recorded in it.

The user types a URL and the wizard produces a scope, which is the one convenience
this cannot do without: making someone hand-write YAML before their first scan is why
the guided flow felt like it was fighting them. What it must not do is turn a keystroke
into an authorization, so three properties are load-bearing:

- **Nothing is written without an explicit yes.** ``plan_web`` asks a separate question
  whose phrasing names the legal claim ("I own this or am authorized to test it"), and
  a no ends the flow. A default-yes prompt would make the record meaningless.
- **The scope is as narrow as the URL.** One host, one port, the scheme in the URL. No
  subdomains, no wildcard path, no second host. A generated scope that covered more
  than the operator typed would authorize on their behalf.
- **It expires soon.** A generated scope lasts hours, not years, because the
  operator did not hold an engagement — they answered a question. The file says so in
  its own header, and it can be edited or deleted like any other.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from securion.core.scope import Scope

#: How long a scope created from a prompt is good for. Hours, because the person who
#: answered the prompt has not shown SecuriON a contract, and the default expiry is the
#: only thing standing between a typed URL and an open-ended permission.
DEFAULT_VALID_HOURS = 8

#: The categories a passive web scan actually exercises. A generated scope grants these
#: and nothing else: there is no active test to authorize here.
PASSIVE_CATEGORIES = ("passive_http", "headers", "tls")


class ScopeNotCreated(ValueError):
    """The answers did not justify writing a scope. Reported, never written."""


def target_from_url(url: str) -> dict[str, object]:
    """One target, taken from the URL and no wider.

    ``example.test:8443/admin`` yields that host, that port, and ``/admin`` — not the
    bare host and not the whole site. Anything the operator did not type is not
    authorised.
    """
    parts = urlsplit(url.strip())
    if parts.scheme not in {"http", "https"}:
        raise ScopeNotCreated(
            f"a web scan needs an http or https URL; got {url!r}. "
            "A local file path is source code — use `code scan --path`, or mobile "
            "assessment for an Android project."
        )
    if not parts.hostname:
        raise ScopeNotCreated(f"no host in {url!r}")

    default_port = 443 if parts.scheme == "https" else 80
    prefix = parts.path or "/"
    return {
        "scheme": parts.scheme,
        "host": parts.hostname,
        "ports": [parts.port or default_port],
        "path_prefixes": [prefix],
        "include_subdomains": False,
    }


def build(
    *,
    url: str,
    owner: str,
    purpose: str,
    hours: int = DEFAULT_VALID_HOURS,
    max_requests: int = 200,
) -> dict[str, object]:
    """The document that will be written, already validated by the real model.

    Building the `Scope` here rather than at write time means an unusable document can
    never reach disk: `Scope` rejects an expiry without a timezone, an empty target, a
    host in both targets and exclusions, and an allowed category that is intrinsically
    forbidden.
    """
    if hours <= 0:
        raise ScopeNotCreated("a generated scope must expire")
    document: dict[str, object] = {
        "authorization": {
            "acknowledged": True,
            "owner": owner.strip(),
            "purpose": purpose.strip(),
            "expires_at": (datetime.now(UTC) + timedelta(hours=hours)).isoformat(),
        },
        "targets": [target_from_url(url)],
        "exclusions": {"hosts": [], "paths": []},
        "limits": {
            "max_requests": max_requests,
            "max_concurrency": 1,
            "requests_per_second": 1,
            "max_duration_seconds": 300,
            "max_redirects": 3,
        },
        "allowed_categories": list(PASSIVE_CATEGORIES),
    }
    Scope.model_validate(document)  # raises on anything unusable
    return document


HEADER = """\
# Written by SecuriON's guided flow from the answers you gave.
#
# It authorises ONE host that you stated you own or are permitted to test, for a few
# hours, at one request per second. Nothing outside this file is in scope, and nothing
# in it goes beyond what you typed.
#
# If you did not intend to authorise this target, delete this file. To widen it, edit
# it by hand — that edit is the record of you deciding to.
"""


def write(document: dict[str, object], *, directory: Path) -> Path:
    """Write the scope beside the working directory and return its path."""
    directory.mkdir(parents=True, exist_ok=True)
    host = str((document["targets"][0])["host"])  # type: ignore[index]
    path = directory / f"securion-scope-{host.replace('.', '-')}.yaml"
    path.write_text(
        HEADER + "\n" + yaml.safe_dump(document, sort_keys=False, allow_unicode=True),
        encoding="utf-8",
    )
    return path
