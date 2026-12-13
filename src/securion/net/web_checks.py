"""Web checks that a passive response can support honestly (V2 WEB-A, WEB-D, WEB-G).

Everything here reads a response that was already fetched. Nothing sends a payload, and
nothing is submitted to the target.

Each check states a precondition and stays quiet when it does not hold, because a check
that fires on a compliant response costs more than a missing one: it teaches the
operator to stop reading the output. The clearest examples are in this module — mixed
content on a plain-HTTP page, a CSRF hint on a GET form, and a sniffable-JSON warning
when `nosniff` is already set are all cases where the correct answer is silence.

What is deliberately absent, because V2 says so:

- authentication-flow testing, IDOR/BOLA/BFLA, business logic — these need authorised
  test accounts and workflow scenarios, and remain `NOT_RUN` with a reason rather than
  pretending;
- runtime XSS confirmation — a general scanner cannot reach it, so the XSS check here is
  an indicator that says so in its own text.
"""

from __future__ import annotations

import re

from securion.models import Confidence, Severity, ValidationStatus
from securion.net.check_ids import EXTRA_CHECK_IDS
from securion.net.checks import CheckOutcome, _finding, _header
from securion.net.http_client import Response

#: Suffixes whose 200 response is an exposed artefact rather than a page.
_EXPOSED_SUFFIXES = (
    ".env",
    ".git/config",
    ".git/head",
    ".htpasswd",
    ".ds_store",
    "wp-config.php",
    "id_rsa",
    ".sql",
    ".bak",
    ".pem",
)


def check_transport(response: Response, *, secure: bool) -> list[CheckOutcome]:
    """WEB-G: transport and information-disclosure checks."""
    return [
        *_check_mixed_content(response, secure=secure),
        *_check_directory_listing(response),
        *_check_exposed_config(response),
        *_check_default_credential_hint(response),
    ]


def check_web_a(response: Response, *, secure: bool) -> list[CheckOutcome]:
    """WEB-A: what a single response reveals about authentication handling."""
    return [
        *_check_password_over_http(response, secure=secure),
        *_check_csrf_token_absent(response),
        *_check_cache_control_on_session(response),
        *_check_session_cookie_prefix(response, secure=secure),
    ]


def check_web_d(response: Response, *, secure: bool) -> list[CheckOutcome]:
    """WEB-D: browser-side injection indicators that need no payload."""
    return [
        *_check_inline_event_handlers(response),
        *_check_sniffable_json(response),
    ]


# -- WEB-G ------------------------------------------------------------------


def _check_mixed_content(response: Response, *, secure: bool) -> list[CheckOutcome]:
    """An HTTPS page referencing http:// sub-resources.

    Reported for an HTTPS response only. On plain HTTP the whole page is cleartext, and
    singling out one sub-resource would be noise rather than a finding.
    """
    if not secure:
        return []
    references = re.findall(
        r"""(?:src|href)\s*=\s*["']http://([^"'\s>]+)""", response.text, re.IGNORECASE
    )
    unique = sorted(set(references))
    if not unique:
        return []
    shown = ", ".join(unique[:3])
    if len(unique) > 3:
        shown += f" (+{len(unique) - 3} more)"
    return [
        _finding(
            check_id="http.mixed-content",
            title="HTTPS page loads resources over plain HTTP",
            category="http_security",
            severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM,
            validation=ValidationStatus.POTENTIAL,
            detail=(
                f"{len(unique)} resource reference(s) use http:// on a page served over "
                f"HTTPS. Those requests are modifiable in transit even though the page "
                f"itself was not, and script loaded that way can read the page."
            ),
            evidence=f"insecure references: {shown}",
            recommendation=(
                "Serve every sub-resource over HTTPS, and add upgrade-insecure-requests "
                "to the Content-Security-Policy while the references are corrected."
            ),
        )
    ]


def _check_directory_listing(response: Response) -> list[CheckOutcome]:
    """A generated directory index.

    Matched on the structure the common servers emit — a title naming a path *and* links
    — rather than on the word "index", which appears in ordinary pages.
    """
    lowered = response.text.lower()
    if not any(
        marker in lowered
        for marker in ("<title>index of /", "<h1>index of /", "directory listing for")
    ):
        return []
    if "<a href=" not in lowered:
        return []
    return [
        _finding(
            check_id="http.directory-listing",
            title="Directory listing is enabled",
            category="information_disclosure",
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            validation=ValidationStatus.CONFIRMED,
            detail=(
                "The server returned a generated listing of a directory. Everything in it "
                "is browsable, including files placed there on the assumption that the "
                "path was unguessable."
            ),
            evidence="response body contains a directory index with links",
            recommendation=(
                "Disable auto-indexing for the path, and review what the directory held."
            ),
        )
    ]


def _check_exposed_config(response: Response) -> list[CheckOutcome]:
    """A configuration, key or backup file served with a body.

    The path is what identifies it. A documentation page that merely discusses `.env` is
    not an exposed file, and the check would be useless if it thought it was.
    """
    path = response.url.split("?", 1)[0].lower()
    if not path.endswith(_EXPOSED_SUFFIXES):
        return []
    if response.status != 200 or not response.body:
        return []
    name = path.rsplit("/", 1)[-1]
    return [
        _finding(
            check_id="http.exposed-configuration",
            title="Configuration or backup file is publicly readable",
            category="information_disclosure",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            validation=ValidationStatus.CONFIRMED,
            detail=(
                f"{name} was served with HTTP 200 and a body. Files of this kind "
                f"routinely hold credentials, database details and application source."
            ),
            evidence=f"{response.status} with {len(response.body)} bytes returned for {name}",
            recommendation=(
                "Remove the file from the web root, move it outside the document root, "
                "and rotate anything it contained."
            ),
        )
    ]


_DEFAULT_CREDENTIAL_PHRASES = (
    "default password is",
    "default credentials are",
    "admin/admin",
    "admin:admin",
    "username: admin, password: admin",
)


def _check_default_credential_hint(response: Response) -> list[CheckOutcome]:
    """A page that advertises a default credential.

    Nothing is submitted: credential guessing is out of scope and this check does not do
    it. The signal is the page saying so, which is the case an operator must fix.
    """
    lowered = response.text.lower()
    hit = next((phrase for phrase in _DEFAULT_CREDENTIAL_PHRASES if phrase in lowered), None)
    if hit is None:
        return []
    return [
        _finding(
            check_id="http.default-credential-hint",
            title="Page advertises default credentials",
            category="authentication",
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            validation=ValidationStatus.NEEDS_REVIEW,
            detail=(
                "The response states a default credential. SecuriON did not test it — "
                "credential guessing is not in scope — but a page that documents the "
                "default usually means it is still in use."
            ),
            evidence=f"page text contains {hit!r}",
            recommendation=(
                "Require a credential change on first use, and confirm defaults are not "
                "shipped enabled."
            ),
        )
    ]


# -- WEB-A ------------------------------------------------------------------


def _check_password_over_http(response: Response, *, secure: bool) -> list[CheckOutcome]:
    """A password input on a page served over plain HTTP."""
    if secure:
        return []
    lowered = response.text.lower()
    if 'type="password"' not in lowered and "type='password'" not in lowered:
        return []
    return [
        _finding(
            check_id="http.password-over-http",
            title="Password field served over plain HTTP",
            category="authentication",
            severity=Severity.HIGH,
            confidence=Confidence.HIGH,
            validation=ValidationStatus.CONFIRMED,
            detail=(
                "The page contains a password input and was served over HTTP, so the "
                "credential is transmitted in clear text and can be read in transit."
            ),
            evidence=f"{response.url} returned a password field with no transport security",
            recommendation=(
                "Serve the login form over HTTPS only, and redirect HTTP requests to it."
            ),
        )
    ]


def _check_csrf_token_absent(response: Response) -> list[CheckOutcome]:
    """A POST form carrying hidden fields but no recognisable CSRF token.

    Deliberately narrow: a form with no hidden fields may be a search box, and a token
    can be named many things, so the finding asks for a review rather than a fix.
    """
    for form in re.findall(
        r"<form[^>]*method\s*=\s*[\"']?post[^>]*>(.*?)</form>",
        response.text,
        re.IGNORECASE | re.DOTALL,
    ):
        if re.search(
            r"csrf|xsrf|authenticity_token|__requestverificationtoken", form, re.IGNORECASE
        ):
            continue
        if re.search(r"<input[^>]*type\s*=\s*[\"']?hidden", form, re.IGNORECASE) is None:
            continue
        return [
            _finding(
                check_id="http.csrf-token-absent",
                title="POST form may lack a CSRF token",
                category="session_management",
                severity=Severity.MEDIUM,
                confidence=Confidence.LOW,
                validation=ValidationStatus.NEEDS_REVIEW,
                detail=(
                    "A POST form carries hidden fields but none whose name resembles a "
                    "CSRF token. The token may be set in a cookie or named unusually, so "
                    "this needs a human look rather than a change."
                ),
                evidence="POST form with hidden inputs and no csrf/xsrf/authenticity field",
                recommendation=(
                    "Confirm the form is protected by a synchroniser token or by a "
                    "SameSite=Strict cookie."
                ),
            )
        ]
    return []


def _check_cache_control_on_session(response: Response) -> list[CheckOutcome]:
    """A response setting a session-like cookie without forbidding caches."""
    set_cookie = response.header("Set-Cookie") or ""
    if not set_cookie:
        return []
    if not any(hint in set_cookie.lower() for hint in ("session", "auth", "token", "sid")):
        return []
    cache_control = (_header(response, "Cache-Control") or "").lower()
    if "no-store" in cache_control or "private" in cache_control:
        return []
    return [
        _finding(
            check_id="http.cache-control-authenticated",
            title="Authenticated response lacks Cache-Control: no-store",
            category="session_management",
            severity=Severity.LOW,
            confidence=Confidence.LOW,
            validation=ValidationStatus.NEEDS_REVIEW,
            detail=(
                "The response sets a session-like cookie but does not forbid caching. A "
                "shared or intermediary cache may retain a copy of a page rendered for "
                "one user."
            ),
            evidence=f"Set-Cookie present; Cache-Control is {cache_control or 'absent'}",
            recommendation="Send Cache-Control: no-store on authenticated responses.",
        )
    ]


def _check_session_cookie_prefix(response: Response, *, secure: bool) -> list[CheckOutcome]:
    """A session cookie without the __Host- prefix, on an HTTPS site.

    `informational`, not a vulnerability. The prefix is hardening that stops a subdomain
    or a plain-HTTP sibling from overwriting the cookie, and many correctly configured
    sites do without it.
    """
    if not secure:
        return []
    values = response.header_values("Set-Cookie")
    if not values:
        return []
    names = [value.split("=", 1)[0].strip() for value in values]
    session_names = [
        name
        for name in names
        if any(hint in name.lower() for hint in ("session", "auth", "sid", "token"))
    ]
    if not session_names or any(name.startswith("__Host-") for name in session_names):
        return []
    return [
        _finding(
            check_id="http.cookie-host-prefix",
            title="Session cookie does not use the __Host- prefix",
            category="session_management",
            severity=Severity.INFORMATIONAL,
            confidence=Confidence.HIGH,
            validation=ValidationStatus.POTENTIAL,
            detail=(
                "The __Host- prefix makes a cookie impossible to set from a subdomain or "
                "over plain HTTP. Without it, a sibling subdomain an attacker can "
                "influence may overwrite the session cookie."
            ),
            evidence=f"session-like cookies without the prefix: {', '.join(session_names[:3])}",
            recommendation=(
                "Rename the cookie to __Host-<name>, and set Secure, Path=/ and no Domain."
            ),
        )
    ]


# -- WEB-D ------------------------------------------------------------------


def _check_inline_event_handlers(response: Response) -> list[CheckOutcome]:
    """Inline event handlers where the CSP does not block them.

    An indicator, not a proven XSS: no payload is sent. A strict `script-src` silences
    it, because the policy is what decides whether such a handler can run.
    """
    if not re.search(
        r"\son(?:click|error|load|mouseover|focus|submit)\s*=", response.text, re.IGNORECASE
    ):
        return []
    csp = (_header(response, "Content-Security-Policy") or "").lower()
    if "script-src" in csp and "unsafe-inline" not in csp:
        return []
    return [
        _finding(
            check_id="http.inline-event-handlers",
            title="Inline event handlers present without a CSP that blocks them",
            category="xss",
            severity=Severity.LOW,
            confidence=Confidence.LOW,
            validation=ValidationStatus.NEEDS_REVIEW,
            detail=(
                "The page uses inline event handler attributes and either has no "
                "Content-Security-Policy or permits inline script, so any script "
                "injection point on this page executes directly. This is an indicator, "
                "not a confirmed cross-site scripting issue: no payload was sent."
            ),
            evidence="inline on* handler attribute found; script-src permits inline script",
            recommendation=(
                "Move handlers into external scripts and add a CSP using a nonce or hash "
                "instead of 'unsafe-inline'."
            ),
        )
    ]


def _check_sniffable_json(response: Response) -> list[CheckOutcome]:
    """A JSON response a browser could be persuaded to treat as HTML."""
    content_type = (_header(response, "Content-Type") or "").lower()
    if "application/json" not in content_type:
        return []
    if "nosniff" in (_header(response, "X-Content-Type-Options") or "").lower():
        return []
    if response.text.lstrip()[:1] not in {"{", "["}:
        return []
    return [
        _finding(
            check_id="http.sniffable-json",
            title="JSON response is sniffable as HTML",
            category="http_security",
            severity=Severity.LOW,
            confidence=Confidence.MEDIUM,
            validation=ValidationStatus.POTENTIAL,
            detail=(
                "A JSON response is served without X-Content-Type-Options: nosniff. A "
                "browser that sniffs the type may render it as HTML, which turns "
                "reflected content in the body into script."
            ),
            evidence=f"Content-Type {content_type} without nosniff",
            recommendation="Send X-Content-Type-Options: nosniff on every response.",
        )
    ]


__all__ = [
    "EXTRA_CHECK_IDS",
    "check_transport",
    "check_web_a",
    "check_web_d",
]
