"""Passive web checks: HTTP security headers, cookies, CORS.

These read a response that was already fetched. They send no payload and change no
server state, which is what makes them safe under the `passive` profile.

Precision is the goal, not coverage: a check that fires on a compliant response is
worse than one that stays quiet, because it trains the operator to ignore output.
Several checks below are deliberately conservative — the CORS wildcard is
`informational`/`needs_review`, not a vulnerability, because wildcard origin is
context-dependent and the blueprint says not to equate the two.
"""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum

from securion.models import Confidence, Severity, ValidationStatus
from securion.net.check_ids import EXTRA_CHECK_IDS
from securion.net.http_client import Response


class CheckStatus(StrEnum):
    """Outcome of one check. `PASS` means executed and nothing found."""

    PASS = "pass"
    FINDING = "finding"


@dataclass(frozen=True)
class CheckOutcome:
    """A finding produced by a passive check, already shaped for the report."""

    check_id: str
    title: str
    category: str
    severity: Severity
    confidence: Confidence
    validation_status: ValidationStatus
    detail: str
    evidence_summary: str
    recommendation: str
    status: CheckStatus = CheckStatus.FINDING


@dataclass(frozen=True)
class CheckDefinition:
    """Metadata about a check, used by the CLI and the report."""

    check_id: str
    title: str
    category: str
    severity: Severity
    passive: bool
    description: str


#: Minimum HSTS lifetime considered meaningful (6 months, per common guidance).
HSTS_MIN_MAX_AGE = 15_552_000

#: Header names implying a session or authentication token.
_SESSION_COOKIE_HINTS = (
    "session",
    "sess",
    "auth",
    "token",
    "jwt",
    "sid",
    "login",
    "remember",
    "csrf",
    "xsrf",
)


# -- helpers -----------------------------------------------------------------


def _header(response: Response, name: str) -> str | None:
    return response.header(name)


def _finding(
    *,
    check_id: str,
    title: str,
    category: str,
    severity: Severity,
    confidence: Confidence,
    validation: ValidationStatus,
    detail: str,
    evidence: str,
    recommendation: str,
) -> CheckOutcome:
    return CheckOutcome(
        check_id=check_id,
        title=title,
        category=category,
        severity=severity,
        confidence=confidence,
        validation_status=validation,
        detail=detail,
        evidence_summary=evidence,
        recommendation=recommendation,
    )


def _cookie_is_session(name: str) -> bool:
    lowered = name.strip().lower()
    return any(hint in lowered for hint in _SESSION_COOKIE_HINTS)


def _parse_cookie(raw: str) -> tuple[str, dict[str, str]]:
    """Split a Set-Cookie value into its name and lowered attributes.

    The value is parsed but never recorded: a finding must not carry a secret.
    """
    segments = [segment.strip() for segment in raw.split(";")]
    first = segments[0]
    name = first.split("=", 1)[0].strip()
    attributes: dict[str, str] = {}
    for segment in segments[1:]:
        if "=" in segment:
            key, _, value = segment.partition("=")
            attributes[key.strip().lower()] = value.strip()
        elif segment:
            attributes[segment.strip().lower()] = ""
    return name, attributes


def _split_set_cookie(values: list[str]) -> list[str]:
    return [value for value in values if value]


# -- HTTP security headers ---------------------------------------------------


def check_security_headers(response: Response, *, secure: bool) -> list[CheckOutcome]:
    """Evaluate the response's security headers.

    ``secure`` says whether the response came over HTTPS. HSTS is meaningless on a
    plain HTTP response, so it is not reported there.
    """
    findings: list[CheckOutcome] = []

    hsts = _header(response, "strict-transport-security")
    if secure:
        if hsts is None:
            findings.append(
                _finding(
                    check_id="http.hsts",
                    title="Missing HTTP Strict Transport Security (HSTS) header",
                    category="http_security",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    validation=ValidationStatus.CONFIRMED,
                    detail=(
                        "The HTTPS response carries no Strict-Transport-Security header, so a "
                        "browser will happily use plain HTTP for this host after the first visit."
                    ),
                    evidence="Response had no Strict-Transport-Security header.",
                    recommendation=(
                        "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains' "
                        "on every HTTPS response, once the whole site is HTTPS-only."
                    ),
                )
            )
        else:
            max_age = _hsts_max_age(hsts)
            if max_age is not None and max_age < HSTS_MIN_MAX_AGE:
                findings.append(
                    _finding(
                        check_id="http.hsts",
                        title="HSTS max-age is too short",
                        category="http_security",
                        severity=Severity.LOW,
                        confidence=Confidence.HIGH,
                        validation=ValidationStatus.CONFIRMED,
                        detail=(
                            f"The HSTS max-age is {max_age} seconds, short enough that the "
                            "protection lapses between visits."
                        ),
                        evidence=f"Strict-Transport-Security: max-age={max_age}",
                        recommendation=(
                            f"Raise max-age to at least {HSTS_MIN_MAX_AGE} (one year) and add "
                            "includeSubDomains when all subdomains are HTTPS."
                        ),
                    )
                )

    csp = _header(response, "content-security-policy")
    if csp is None:
        findings.append(
            _finding(
                check_id="http.csp",
                title="Missing Content-Security-Policy header",
                category="http_security",
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                validation=ValidationStatus.CONFIRMED,
                detail=(
                    "No Content-Security-Policy is present. The browser has no instruction "
                    "restricting where scripts and other resources may come from."
                ),
                evidence="Response had no Content-Security-Policy header.",
                recommendation=(
                    "Define a policy starting from \"default-src 'self'\" and add the "
                    "specific origins the application actually needs."
                ),
            )
        )
    else:
        lowered = csp.lower()
        if "'unsafe-inline'" in lowered:
            findings.append(
                _finding(
                    check_id="http.csp",
                    title="Content-Security-Policy allows 'unsafe-inline'",
                    category="http_security",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.MEDIUM,
                    validation=ValidationStatus.NEEDS_REVIEW,
                    detail=(
                        "The policy permits inline scripts or styles ('unsafe-inline'), which "
                        "removes most of the protection against injected script."
                    ),
                    evidence="Content-Security-Policy contains 'unsafe-inline'.",
                    recommendation=(
                        "Move inline code into external files and rely on nonces or hashes "
                        "instead of 'unsafe-inline'."
                    ),
                )
            )
        if _csp_has_wildcard_source(lowered):
            findings.append(
                _finding(
                    check_id="http.csp",
                    title="Content-Security-Policy uses a wildcard source",
                    category="http_security",
                    severity=Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    validation=ValidationStatus.NEEDS_REVIEW,
                    detail=(
                        "A wildcard source in the policy permits loading from any host, which "
                        "largely defeats the restriction."
                    ),
                    evidence="Content-Security-Policy includes a wildcard source expression.",
                    recommendation="Replace wildcard sources with the exact origins required.",
                )
            )

    nosniff = _header(response, "x-content-type-options")
    if nosniff is None or nosniff.strip().lower() != "nosniff":
        findings.append(
            _finding(
                check_id="http.x-content-type-options",
                title="Missing 'X-Content-Type-Options: nosniff'",
                category="http_security",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                validation=ValidationStatus.CONFIRMED,
                detail=(
                    "Without 'nosniff' a browser may reinterpret a response as a different "
                    "content type than the server declared."
                ),
                evidence="Response did not set X-Content-Type-Options: nosniff.",
                recommendation="Send 'X-Content-Type-Options: nosniff' on all responses.",
            )
        )

    xfo = _header(response, "x-frame-options")
    frame_ancestors = csp is not None and "frame-ancestors" in csp.lower()
    if xfo is None and not frame_ancestors:
        findings.append(
            _finding(
                check_id="http.clickjacking",
                title="No clickjacking protection",
                category="http_security",
                severity=Severity.MEDIUM,
                confidence=Confidence.HIGH,
                validation=ValidationStatus.CONFIRMED,
                detail=(
                    "Neither X-Frame-Options nor a CSP frame-ancestors directive is present, "
                    "so the page can be framed by another site."
                ),
                evidence="Response had no X-Frame-Options and no frame-ancestors directive.",
                recommendation=(
                    "Send 'X-Frame-Options: DENY' (or SAMEORIGIN) and add "
                    "\"frame-ancestors 'none'\" to the Content-Security-Policy."
                ),
            )
        )

    referrer = _header(response, "referrer-policy")
    if referrer is None:
        findings.append(
            _finding(
                check_id="http.referrer-policy",
                title="Missing Referrer-Policy header",
                category="http_security",
                severity=Severity.LOW,
                confidence=Confidence.MEDIUM,
                validation=ValidationStatus.CONFIRMED,
                detail=(
                    "The browser default may send full URLs to other origins, leaking paths "
                    "and identifiers through the Referer header."
                ),
                evidence="Response had no Referrer-Policy header.",
                recommendation=(
                    "Send 'Referrer-Policy: strict-origin-when-cross-origin' or stricter."
                ),
            )
        )

    disclosures = _technology_disclosures(response)
    if disclosures:
        findings.append(
            _finding(
                check_id="http.info-disclosure",
                title="Server technology and version disclosed",
                category="http_security",
                severity=Severity.LOW,
                confidence=Confidence.HIGH,
                validation=ValidationStatus.CONFIRMED,
                detail=(
                    "Response headers name the server software"
                    + (
                        " including a version"
                        if any(has_version for _n, has_version, _v in disclosures)
                        else ""
                    )
                    + ": "
                    + ", ".join(
                        f"{_header_label(name)}={value[:60]}" for name, _v, value in disclosures
                    )
                    + ". Knowing the product and version helps an attacker target published "
                    "issues for it."
                ),
                evidence="Headers disclosed: "
                + ", ".join(f"{name}: {value[:60]}" for name, _has_version, value in disclosures),
                recommendation=(
                    "Remove product/version tokens from Server and X-Powered-By, or set a "
                    "generic value, at the reverse proxy if not in the application."
                ),
            )
        )

    return findings


def _hsts_max_age(value: str) -> int | None:
    match = re.search(r"max-age\s*=\s*\"?(\d+)", value, re.IGNORECASE)
    return int(match.group(1)) if match else None


def _csp_has_wildcard_source(policy: str) -> bool:
    """A bare '*' source permits any host. 'self' and specific origins do not."""
    for directive in policy.split(";"):
        parts = directive.split()
        if len(parts) >= 2 and "*" in parts[1:]:
            return True
    return False


def _technology_disclosures(response: Response) -> list[tuple[str, bool, str]]:
    """Server / X-Powered-By values that name software, as (header, has_version, value)."""
    found: list[tuple[str, bool, str]] = []
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-generator"):
        value = _header(response, name)
        if not value:
            continue
        token = value.strip()
        if token.lower() in {"server", "unknown", "-"}:
            continue
        if _looks_like_product(token):
            found.append((name, bool(re.search(r"\d+\.\d+", token)), token))
    return found


def _header_label(name: str) -> str:
    """Canonical display form of a header name, e.g. 'x-powered-by' -> 'X-Powered-By'."""
    return "-".join(part.capitalize() for part in name.split("-"))


def _looks_like_product(value: str) -> bool:
    """A product token, not a generic word. One bare word with no version is common
    boilerplate and does not reveal much."""
    return bool(re.search(r"[/\d]", value))


# -- cookies -----------------------------------------------------------------


def check_cookies(response: Response) -> list[CheckOutcome]:
    """Flag session cookies missing HttpOnly, Secure or SameSite.

    Non-session cookies (a theme preference, say) are held to a lower standard on
    purpose: flagging every cookie would bury the findings that matter.
    """
    raw_values = [value for key, value in response.headers.items() if key.lower() == "set-cookie"]
    findings: list[CheckOutcome] = []
    for raw in raw_values:
        name, attributes = _parse_cookie(raw)
        if not name:
            continue
        if not _cookie_is_session(name):
            # A preference cookie carries no authority, so missing attributes on it
            # are not a weakness. Reporting them would bury the session findings.
            continue
        lowered_name = name.lower()
        if "httponly" not in attributes:
            findings.append(
                _finding(
                    check_id="http.cookie-httponly",
                    title="Session cookie is readable by JavaScript",
                    category="session_management",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    validation=ValidationStatus.CONFIRMED,
                    detail=(
                        f"The cookie {name!r} has no HttpOnly attribute, so injected "
                        "script can read it and an attacker can steal the session."
                    ),
                    evidence=f"Set-Cookie for {name!r} lacked HttpOnly.",
                    recommendation=f"Add 'HttpOnly' to the {name!r} cookie.",
                )
            )
        if "secure" not in attributes:
            findings.append(
                _finding(
                    check_id="http.cookie-secure",
                    title="Session cookie may be sent over plain HTTP",
                    category="session_management",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    validation=ValidationStatus.CONFIRMED,
                    detail=(
                        f"The cookie {name!r} has no Secure attribute, so it can be sent "
                        "over an unencrypted connection and observed in transit."
                    ),
                    evidence=f"Set-Cookie for {name!r} lacked Secure.",
                    recommendation=f"Add 'Secure' to the {name!r} cookie and serve only HTTPS.",
                )
            )
        if "samesite" not in attributes:
            findings.append(
                _finding(
                    check_id="http.cookie-samesite",
                    title="Cookie has no SameSite attribute",
                    category="session_management",
                    severity=Severity.LOW,
                    confidence=Confidence.MEDIUM,
                    validation=ValidationStatus.NEEDS_REVIEW,
                    detail=(
                        f"The cookie {lowered_name!r} does not set SameSite, so browsers fall "
                        "back to their default policy, which has varied across versions."
                    ),
                    evidence=f"Set-Cookie for {name!r} lacked a SameSite attribute.",
                    recommendation=(
                        f"Set 'SameSite=Lax' (or 'Strict' where the workflow allows) on {name!r}."
                    ),
                )
            )
    return findings


# -- CORS --------------------------------------------------------------------


def check_cors(response: Response) -> list[CheckOutcome]:
    """Evaluate cross-origin policy headers.

    A wildcard alone is not reported as a vulnerability: it is harmless for a public,
    unauthenticated endpoint. It becomes meaningful when credentials are allowed or
    when the origin is echoed back.
    """
    allow_origin = _header(response, "access-control-allow-origin")
    allow_credentials = (
        (_header(response, "access-control-allow-credentials") or "").strip().lower()
    )

    if allow_origin is None:
        return []

    credentials = allow_credentials == "true"
    findings: list[CheckOutcome] = []

    if allow_origin.strip() == "*":
        if credentials:
            findings.append(
                _finding(
                    check_id="http.cors-wildcard-credentials",
                    title="CORS allows any origin with credentials",
                    category="cors",
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH,
                    validation=ValidationStatus.NEEDS_REVIEW,
                    detail=(
                        "Access-Control-Allow-Origin is '*' with credentials allowed. Browsers "
                        "generally refuse this combination, so either the policy is broken or a "
                        "proxy rewrites one of the headers."
                    ),
                    evidence="Allow-Origin: *, Allow-Credentials: true",
                    recommendation=(
                        "Allow only the specific application origins and echo them after an "
                        "allowlist check."
                    ),
                )
            )
        else:
            findings.append(
                _finding(
                    check_id="http.cors-wildcard",
                    title="CORS allows any origin",
                    category="cors",
                    severity=Severity.INFORMATIONAL,
                    confidence=Confidence.MEDIUM,
                    validation=ValidationStatus.NEEDS_REVIEW,
                    detail=(
                        "Access-Control-Allow-Origin is '*'. This is fine for fully public, "
                        "unauthenticated data and unsafe for anything user-specific. Confirm "
                        "whether this endpoint returns only public content."
                    ),
                    evidence="Allow-Origin: *",
                    recommendation=(
                        "Restrict the allowed origins to those the application needs, unless "
                        "the endpoint is genuinely public."
                    ),
                )
            )
        return findings

    origin = allow_origin.strip()
    reflected = origin not in {"null"} and not origin.startswith("http://127.0.0.1")
    if credentials and reflected:
        findings.append(
            _finding(
                check_id="http.cors-reflection",
                title="CORS permits a specific origin with credentials",
                category="cors",
                severity=Severity.MEDIUM,
                confidence=Confidence.MEDIUM,
                validation=ValidationStatus.NEEDS_REVIEW,
                detail=(
                    f"The response mirrors cross-origin access to {origin!r} while allowing "
                    "credentials. If that origin is attacker-controlled, it can read "
                    "authenticated responses."
                ),
                evidence=f"Allow-Origin: {origin}, Allow-Credentials: true",
                recommendation=(
                    "Verify the origin against a fixed allowlist rather than echoing the "
                    "request's Origin header."
                ),
            )
        )
    return findings


# -- registry ----------------------------------------------------------------


@dataclass(frozen=True)
class _Check:
    check_id: str
    title: str
    category: str
    severity: Severity
    description: str
    passive: bool = True


_PASSIVE_CHECKS: tuple[_Check, ...] = (
    _Check(
        "http.hsts",
        "HSTS present and long enough",
        "http_security",
        Severity.MEDIUM,
        "Checks Strict-Transport-Security over HTTPS.",
    ),
    _Check(
        "http.csp",
        "Content-Security-Policy present and restrictive",
        "http_security",
        Severity.MEDIUM,
        "Checks for a CSP and for wildcard or inline allowances.",
    ),
    _Check(
        "http.x-content-type-options",
        "nosniff set",
        "http_security",
        Severity.LOW,
        "Checks X-Content-Type-Options.",
    ),
    _Check(
        "http.clickjacking",
        "Clickjacking protection",
        "http_security",
        Severity.MEDIUM,
        "Checks X-Frame-Options or CSP frame-ancestors.",
    ),
    _Check(
        "http.referrer-policy",
        "Referrer-Policy set",
        "http_security",
        Severity.LOW,
        "Checks Referrer-Policy.",
    ),
    _Check(
        "http.info-disclosure",
        "No technology disclosure",
        "http_security",
        Severity.LOW,
        "Checks Server / X-Powered-By for product and version tokens.",
    ),
    _Check(
        "http.cookie-httponly",
        "Session cookies use HttpOnly",
        "session_management",
        Severity.MEDIUM,
        "Checks session cookies can't be read by script.",
    ),
    _Check(
        "http.cookie-secure",
        "Session cookies use Secure",
        "session_management",
        Severity.MEDIUM,
        "Checks session cookies are HTTPS-only.",
    ),
    _Check(
        "http.cookie-samesite",
        "Cookies set SameSite",
        "session_management",
        Severity.LOW,
        "Checks cookies carry an explicit SameSite policy.",
    ),
    _Check(
        "http.cors-wildcard",
        "CORS origin policy",
        "cors",
        Severity.INFORMATIONAL,
        "Checks Access-Control-Allow-Origin is not overly broad.",
    ),
    _Check(
        "http.cors-wildcard-credentials",
        "CORS does not combine wildcard and credentials",
        "cors",
        Severity.HIGH,
        "Checks the dangerous wildcard + credentials combination.",
    ),
    _Check(
        "http.cors-reflection",
        "CORS origin allowlist is fixed",
        "cors",
        Severity.MEDIUM,
        "Checks credentialed CORS is restricted to known origins.",
    ),
)

CHECK_REGISTRY: tuple[CheckDefinition, ...] = tuple(
    CheckDefinition(
        check_id=check.check_id,
        title=check.title,
        category=check.category,
        severity=check.severity,
        passive=check.passive,
        description=check.description,
    )
    for check in _PASSIVE_CHECKS
)

Runner = Callable[..., list[CheckOutcome]]


def run_passive_checks(response: Response, *, secure: bool) -> list[CheckOutcome]:
    """Run every passive check against one response and return the findings.

    The extended module is imported here rather than at module scope: it imports from
    this module, and a top-level import would be circular.
    """
    from securion.net.web_checks import check_transport, check_web_a, check_web_d

    findings: list[CheckOutcome] = []
    findings.extend(check_security_headers(response, secure=secure))
    findings.extend(check_cookies(response))
    findings.extend(check_cors(response))
    findings.extend(check_transport(response, secure=secure))
    findings.extend(check_web_a(response, secure=secure))
    findings.extend(check_web_d(response, secure=secure))
    return sorted(findings, key=lambda entry: entry.check_id)


def executed_check_ids(response: Response, *, secure: bool) -> list[str]:
    """Ids of every check that was executed for this response.

    Distinct from findings so a report can state "12 checks ran, 3 passed" instead
    of implying untested areas are clean. Checks whose precondition did not apply
    (HSTS on a plain-HTTP response, CORS when no CORS header is present) still count
    as executed: they were evaluated and correctly had nothing to say.
    """
    findings = run_passive_checks(response, secure=secure)
    executed = {check.check_id for check in CHECK_REGISTRY}
    executed.update(EXTRA_CHECK_IDS)
    # A check that fired is definitely executed; include them so a registry entry
    # missing from the derived set cannot silently drop a real finding.
    executed.update(entry.check_id for entry in findings)
    return sorted(executed)


def passed_check_ids(response: Response, *, secure: bool) -> list[str]:
    """Ids of checks that executed and found nothing."""
    fired = {entry.check_id for entry in run_passive_checks(response, secure=secure)}
    return [
        check_id
        for check_id in executed_check_ids(response, secure=secure)
        if check_id not in fired
    ]


__all__ = [
    "CHECK_REGISTRY",
    "EXTRA_CHECK_IDS",
    "CheckDefinition",
    "CheckOutcome",
    "CheckStatus",
    "check_cookies",
    "check_cors",
    "check_security_headers",
    "executed_check_ids",
    "passed_check_ids",
    "run_passive_checks",
]
