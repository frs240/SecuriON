"""Comparing what two authorised identities can see (V2 WEB-B).

IDOR, BOLA and BFLA reduce to one question: does identity B receive something that
belongs to identity A? Answering it needs two things SecuriON cannot invent — two sets
of credentials the operator is authorised to use, and the URLs they want compared. Both
come from a file the operator writes.

The rules this keeps:

- **No credential guessing or enumeration.** The URLs are supplied; the check sends the
  same request with each identity and compares the answers. It never varies an id.
- **No credential values in output.** An identity records its header *names*; the values
  live only in memory and in the operator's file.
- **No response bodies in output.** Comparison is over status, length and a SHA-256 of
  the body. A body can contain another user's data, and a report is not the place for it.
- **No claim about authorization in general.** A pair whose responses differ is reported
  with the observation; whether it violates the business rule is a human decision.
- **A server error is not a finding.** A 500 on the second identity says the app is
  broken, not that access control failed open.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

import yaml

from securion.models import Confidence, Severity, ValidationStatus
from securion.net.http_client import Response

#: Path fragments that indicate a privileged operation. Used only for BFLA: if the path
#: itself says "admin", both identities reaching it is worth reporting even though a
#: perfectly public admin page would be a false positive — which is why the finding is
#: `needs_review`, not confirmed.
_PRIVILEGED_PATH_HINTS = ("/admin", "/internal", "/manage", "/superuser", "/root", "/system")

#: Statuses that mean the request was denied, which is the correct outcome for the
#: second identity.
_DENIED = frozenset({401, 403, 404, 405, 451})


class _Client(Protocol):
    def get(self, url: str, *, headers: dict[str, str] | None = None) -> Response: ...


@dataclass(frozen=True)
class Identity:
    """One authorised set of credentials.

    ``headers`` holds the values; ``to_dict`` never does. That asymmetry is deliberate:
    the value is needed to make the request and must not be needed by anything else.
    """

    name: str
    headers: dict[str, str]

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError("an identity needs a name")
        if not self.headers:
            raise ValueError(f"identity {self.name!r} has no headers")

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "header_names": sorted(self.headers)}


@dataclass(frozen=True)
class IdentityFinding:
    rule_id: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    validation: ValidationStatus
    detail: str
    recommendation: str
    url: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "category": self.category,
            "severity": self.severity.value,
            "confidence": self.confidence.value,
            "validation": self.validation.value,
            "detail": self.detail,
            "recommendation": self.recommendation,
            "url": self.url,
        }


@dataclass
class IdentitySet:
    """The comparison to run."""

    identities: list[Identity]
    urls: list[str]
    #: Which identity owns the object, when the operator knows. Turns an observation
    #: ("both can read it") into a finding ("B can read A's object").
    owner: str | None = None

    def __post_init__(self) -> None:
        if len(self.identities) < 2:
            raise ValueError("a comparison needs at least two identities")
        if not self.urls:
            raise ValueError("a comparison needs at least one url")
        if self.owner is not None and self.owner not in {i.name for i in self.identities}:
            raise ValueError(f"owner {self.owner!r} is not one of the identities")

    def to_dict(self) -> dict[str, Any]:
        return {
            "identities": [identity.to_dict() for identity in self.identities],
            "urls": list(self.urls),
            "owner": self.owner,
        }


@dataclass
class IdentityComparison:
    """What the comparison saw, and what it means."""

    identity_set: IdentitySet
    findings: list[IdentityFinding] = field(default_factory=list)
    observations: list[dict[str, Any]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    requests_made: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "identities": [identity.name for identity in self.identity_set.identities],
            "urls": list(self.identity_set.urls),
            "findings": [finding.to_dict() for finding in self.findings],
            "observations": list(self.observations),
            "notes": list(self.notes),
            "requests_made": len(self.requests_made),
        }


def load_identities(path: Path) -> IdentitySet:
    """Read an identities file. The file is the operator's and is gitignored."""
    if not path.is_file():
        raise ValueError(f"identities file not found: {path}")
    try:
        document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as exc:
        raise ValueError(f"invalid YAML in {path}: {exc}") from exc
    if not isinstance(document, dict):
        raise ValueError(f"{path} must contain a mapping at the top level")

    entries = document.get("identities") or []
    identities: list[Identity] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        headers = entry.get("headers") or {}
        if not isinstance(headers, dict) or not headers:
            raise ValueError(f"identity {entry.get('name')!r} has no headers")
        identities.append(
            Identity(
                name=str(entry.get("name") or ""),
                headers={str(key): str(value) for key, value in headers.items()},
            )
        )

    urls = [str(url) for url in (document.get("urls") or [])]
    return IdentitySet(identities=identities, urls=urls, owner=document.get("owner"))


def compare_identities(identity_set: IdentitySet, *, client: _Client) -> IdentityComparison:
    """Send each URL with each identity and report the differences that matter."""
    comparison = IdentityComparison(identity_set=identity_set)

    # The baseline is the named owner when the operator supplied one, and the first
    # identity otherwise. Every other identity is then compared against it — including
    # when no owner is named, which is the case where only the privileged-path check can
    # say anything.
    owner_name = identity_set.owner or identity_set.identities[0].name
    by_name = {identity.name: identity for identity in identity_set.identities}
    baseline_identity = by_name[owner_name]

    for url in identity_set.urls:
        baseline = client.get(url, headers=baseline_identity.headers)
        comparison.requests_made.append(
            {
                "identity": baseline_identity.name,
                "url": url,
                "status": baseline.status,
                "length": len(baseline.body),
            }
        )

        for identity in identity_set.identities:
            if identity.name == owner_name:
                continue
            response = client.get(url, headers=identity.headers)
            comparison.requests_made.append(
                {
                    "identity": identity.name,
                    "url": url,
                    "status": response.status,
                    "length": len(response.body),
                }
            )
            _evaluate_pair(comparison, url, identity, response, baseline)

    return comparison


def _evaluate_pair(
    comparison: IdentityComparison,
    url: str,
    identity: Identity,
    response: Response,
    baseline: Response,
) -> None:
    if response.status >= 500:
        comparison.notes.append(
            f"{url} returned {response.status} for {identity.name}: a server error, not an "
            f"authorization result"
        )
        return

    if response.status in _DENIED:
        return

    observation = {
        "url": url,
        "identity": identity.name,
        "status": response.status,
        "body_hash": _hash(response.body),
        "body_differs": _hash(response.body) != _hash(baseline.body),
        "length": len(response.body),
    }
    comparison.observations.append(observation)

    same_body = _hash(response.body) == _hash(baseline.body)
    privileged = any(hint in url.lower() for hint in _PRIVILEGED_PATH_HINTS)
    owner = comparison.identity_set.owner

    if privileged:
        comparison.findings.append(
            IdentityFinding(
                rule_id="http.bfla-privileged-path",
                title="A privileged path answers for more than one identity",
                category="access_control",
                severity=Severity.MEDIUM,
                confidence=Confidence.LOW,
                validation=ValidationStatus.NEEDS_REVIEW,
                detail=(
                    f"{url} returned {response.status} to {identity.name} as well as to the "
                    f"baseline identity. The path names a privileged operation, so either "
                    f"both identities are meant to reach it or the check is missing."
                ),
                recommendation=(
                    "Confirm the endpoint enforces a role check server-side, and that the "
                    "authorised identity is the one intended."
                ),
                url=url,
            )
        )

    if same_body and owner is not None and identity.name != owner:
        comparison.findings.append(
            IdentityFinding(
                rule_id="http.bola-shared-object",
                title="A second identity receives the same object as the owner",
                category="access_control",
                severity=Severity.HIGH,
                confidence=Confidence.MEDIUM,
                validation=ValidationStatus.POTENTIAL,
                detail=(
                    f"{identity.name} received a response identical to {owner}'s for {url} "
                    f"(status {response.status}, {len(response.body)} bytes, same hash). "
                    f"This is the IDOR/BOLA shape: the object was requested with the owner's "
                    f"identifier and the server returned it to a different identity."
                ),
                recommendation=(
                    "Authorize each object request against the requesting identity on the "
                    "server, not by hiding the link in the client."
                ),
                url=url,
            )
        )


def _hash(body: bytes) -> str:
    return hashlib.sha256(body).hexdigest()


__all__ = [
    "Identity",
    "IdentityComparison",
    "IdentityFinding",
    "IdentitySet",
    "compare_identities",
    "load_identities",
]
