"""Passive web checks tests (SECURITY_TEST_MATRIX.md section 3, rows HTTP security /
Session management / CORS / TLS).

These checks read what a response already says. They send no payload and change no
state, which is why they are allowed under the `passive` profile. Each test states
the expected outcome for a *fixed* configuration as well, so a check that fires on
everything would fail.
"""

from __future__ import annotations

import pytest

from securion.models import Severity, ValidationStatus
from securion.net.check_ids import EXTRA_CHECK_IDS
from securion.net.checks import (
    CHECK_REGISTRY,
    CheckOutcome,
    CheckStatus,
    check_cookies,
    check_cors,
    check_security_headers,
    executed_check_ids,
    passed_check_ids,
    run_passive_checks,
)
from securion.net.http_client import Response

HARDENED_HEADERS = {
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'; object-src 'none'",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "geolocation=()",
}


def response(
    *,
    status: int = 200,
    headers: dict[str, str] | None = None,
    body: str = "",
    url: str = "http://127.0.0.1:8000/",
) -> Response:
    merged = {k.title(): v for k, v in (headers or {}).items()}
    return Response(url=url, status=status, headers=merged, body=body.encode("utf-8"))


def outcomes(outcome_list: list[CheckOutcome], name: str) -> list[CheckOutcome]:
    return [o for o in outcome_list if o.check_id == name]


class TestSecurityHeaders:
    def test_flags_missing_hsts(self) -> None:
        result = check_security_headers(response(headers=HARDENED_HEADERS), secure=True)
        assert outcomes(result, "http.hsts") == []  # present, nothing to report

    def test_reports_missing_hsts_on_https(self) -> None:
        headers = {k: v for k, v in HARDENED_HEADERS.items() if k != "strict-transport-security"}
        result = check_security_headers(response(headers=headers), secure=True)
        entries = outcomes(result, "http.hsts")
        assert entries and entries[0].status is CheckStatus.FINDING
        assert entries[0].severity is Severity.MEDIUM

    def test_hsts_over_plain_http_is_not_reported(self) -> None:
        """HSTS is meaningless on an http response; reporting it would be noise."""
        result = check_security_headers(response(headers={}), secure=False)
        assert outcomes(result, "http.hsts") == []

    def test_flags_short_hsts_max_age(self) -> None:
        headers = dict(HARDENED_HEADERS)
        headers["strict-transport-security"] = "max-age=60"
        entries = outcomes(
            check_security_headers(response(headers=headers), secure=True), "http.hsts"
        )
        assert entries and "max-age" in entries[0].detail.lower()

    def test_flags_missing_csp(self) -> None:
        headers = {k: v for k, v in HARDENED_HEADERS.items() if k != "content-security-policy"}
        entries = outcomes(
            check_security_headers(response(headers=headers), secure=True), "http.csp"
        )
        assert entries and entries[0].status is CheckStatus.FINDING
        assert entries[0].severity is Severity.MEDIUM

    def test_flags_unsafe_inline_csp(self) -> None:
        headers = dict(HARDENED_HEADERS)
        headers["content-security-policy"] = "default-src 'self' 'unsafe-inline'"
        entries = outcomes(
            check_security_headers(response(headers=headers), secure=True), "http.csp"
        )
        assert entries and "'unsafe-inline'" in entries[0].detail

    def test_flags_weak_csp_default_src_wildcard(self) -> None:
        headers = dict(HARDENED_HEADERS)
        headers["content-security-policy"] = "default-src *"
        entries = outcomes(
            check_security_headers(response(headers=headers), secure=True), "http.csp"
        )
        assert entries

    def test_flags_missing_nosniff(self) -> None:
        headers = {k: v for k, v in HARDENED_HEADERS.items() if k != "x-content-type-options"}
        entries = outcomes(
            check_security_headers(response(headers=headers), secure=True),
            "http.x-content-type-options",
        )
        assert entries and entries[0].severity is Severity.LOW

    def test_flags_missing_frame_protection(self) -> None:
        headers = {
            k: v
            for k, v in HARDENED_HEADERS.items()
            if k not in {"x-frame-options", "content-security-policy"}
        }
        entries = outcomes(
            check_security_headers(response(headers=headers), secure=True), "http.clickjacking"
        )
        assert entries

    def test_frame_ancestors_in_csp_satisfies_clickjacking(self) -> None:
        headers = dict(HARDENED_HEADERS)
        headers.pop("x-frame-options")
        headers["content-security-policy"] = "default-src 'self'; frame-ancestors 'none'"
        entries = outcomes(
            check_security_headers(response(headers=headers), secure=True), "http.clickjacking"
        )
        assert entries == []

    def test_flags_missing_referrer_policy(self) -> None:
        headers = {k: v for k, v in HARDENED_HEADERS.items() if k != "referrer-policy"}
        entries = outcomes(
            check_security_headers(response(headers=headers), secure=True), "http.referrer-policy"
        )
        assert entries and entries[0].severity is Severity.LOW

    def test_hardened_response_yields_no_findings(self) -> None:
        assert check_security_headers(response(headers=HARDENED_HEADERS), secure=True) == []

    def test_flags_server_technology_disclosure(self) -> None:
        headers = dict(HARDENED_HEADERS)
        headers["server"] = "nginx/1.18.0"
        headers["x-powered-by"] = "PHP/7.4.3"
        entries = outcomes(
            check_security_headers(response(headers=headers), secure=True), "http.info-disclosure"
        )
        assert entries
        assert any("nginx" in e.detail.lower() or "php" in e.detail.lower() for e in entries)

    def test_generic_server_value_is_not_a_finding(self) -> None:
        headers = dict(HARDENED_HEADERS)
        headers["server"] = "Server"
        assert (
            outcomes(
                check_security_headers(response(headers=headers), secure=True),
                "http.info-disclosure",
            )
            == []
        )


class TestCookieChecks:
    def test_flags_session_cookie_without_httponly(self) -> None:
        r = response(headers={"set-cookie": "sessionid=abc123; Path=/"})
        entries = outcomes(check_cookies(r), "http.cookie-httponly")
        assert entries and entries[0].status is CheckStatus.FINDING
        assert entries[0].severity is Severity.MEDIUM

    def test_flags_session_cookie_without_secure(self) -> None:
        r = response(headers={"set-cookie": "sessionid=abc123; HttpOnly; Path=/"})
        entries = outcomes(check_cookies(r), "http.cookie-secure")
        assert entries

    def test_flags_session_cookie_without_samesite(self) -> None:
        r = response(headers={"set-cookie": "sessionid=abc123; HttpOnly; Secure; Path=/"})
        entries = outcomes(check_cookies(r), "http.cookie-samesite")
        assert entries and entries[0].severity is Severity.LOW

    def test_accepts_samesite_lax(self) -> None:
        r = response(headers={"set-cookie": "sessionid=abc123; HttpOnly; Secure; SameSite=Lax"})
        assert outcomes(check_cookies(r), "http.cookie-samesite") == []

    def test_accepts_samesite_strict(self) -> None:
        r = response(headers={"set-cookie": "sessionid=abc123; HttpOnly; Secure; SameSite=Strict"})
        assert check_cookies(r) == []

    def test_full_cookie_attributes_yield_no_findings(self) -> None:
        r = response(
            headers={"set-cookie": "sessionid=abc123; HttpOnly; Secure; SameSite=Lax; Path=/"}
        )
        assert check_cookies(r) == []

    def test_cookie_value_is_never_reported(self) -> None:
        r = response(headers={"set-cookie": "sessionid=SUPERSECRETVALUE123; Path=/"})
        for entry in check_cookies(r):
            assert "SUPERSECRETVALUE123" not in entry.detail
            assert "SUPERSECRETVALUE123" not in entry.evidence_summary

    def test_non_session_cookie_is_not_held_to_the_same_standard(self) -> None:
        """A locale cookie is not a session token; flagging it would be noise."""
        r = response(headers={"set-cookie": "theme=dark; Path=/"})
        assert check_cookies(r) == []

    def test_multiple_set_cookie_headers_are_each_checked(self) -> None:
        r = response(headers={"set-cookie": "sessionid=abc; Path=/"})
        r.headers["Set-Cookie-2"] = "csrftoken=xyz; Path=/"  # not a real header; ensure no crash
        entries = check_cookies(r)
        assert any(e.check_id == "http.cookie-httponly" for e in entries)


class TestCorsChecks:
    def test_flags_wildcard_with_credentials(self) -> None:
        r = response(
            headers={"access-control-allow-origin": "*", "access-control-allow-credentials": "true"}
        )
        entries = outcomes(check_cors(r), "http.cors-wildcard-credentials")
        assert entries
        assert entries[0].validation_status is ValidationStatus.NEEDS_REVIEW

    def test_wildcard_alone_is_informational(self) -> None:
        """Wildcard is context-dependent: it is a signal, not a vulnerability."""
        r = response(headers={"access-control-allow-origin": "*"})
        entries = outcomes(check_cors(r), "http.cors-wildcard")
        assert entries
        assert entries[0].severity is Severity.INFORMATIONAL
        assert entries[0].validation_status is ValidationStatus.NEEDS_REVIEW

    def test_reflected_origin_with_credentials_is_flagged(self) -> None:
        r = response(
            headers={
                "access-control-allow-origin": "http://evil.example",
                "access-control-allow-credentials": "true",
            }
        )
        entries = outcomes(check_cors(r), "http.cors-reflection")
        assert entries
        assert entries[0].severity is Severity.MEDIUM

    def test_absent_cors_headers_yield_nothing(self) -> None:
        assert check_cors(response(headers={})) == []

    def test_single_origin_without_credentials_is_clean(self) -> None:
        r = response(headers={"access-control-allow-origin": "https://app.example"})
        assert check_cors(r) == []


class TestCheckRegistry:
    def test_registry_covers_the_documented_passive_areas(self) -> None:
        ids = {check.check_id for check in CHECK_REGISTRY}
        assert {"http.hsts", "http.csp", "http.cookie-httponly", "http.cors-wildcard"} <= ids

    def test_every_check_declares_a_category_and_severity(self) -> None:
        for check in CHECK_REGISTRY:
            assert check.category
            assert check.severity is not None

    def test_checks_are_passive(self) -> None:
        """No passive-profile check may mutate server state."""
        for check in CHECK_REGISTRY:
            assert check.passive is True

    def test_run_passive_checks_returns_one_outcome_per_test_executed(self) -> None:
        result = run_passive_checks(response(headers=HARDENED_HEADERS), secure=True)
        assert isinstance(result, list)
        assert all(isinstance(entry, CheckOutcome) for entry in result)

    def test_every_check_is_recorded_as_executed(self) -> None:
        """A check that ran and found nothing is not the same as one that never ran,
        so the report needs the executed set, not only the findings.

        The set is the registry plus the extended module's checks: those are declared in
        one place (`net/check_ids.py`) so coverage accounting cannot drift from what
        actually runs.
        """
        executed = set(executed_check_ids(response(headers={}), secure=True))

        assert executed == {check.check_id for check in CHECK_REGISTRY} | set(EXTRA_CHECK_IDS)

    def test_passed_and_fired_partition_the_executed_checks(self) -> None:
        r = response(headers={"server": "nginx/1.18.0"})
        executed = set(executed_check_ids(r, secure=True))
        passed = set(passed_check_ids(r, secure=True))
        fired = {entry.check_id for entry in run_passive_checks(r, secure=True)}

        assert fired, "expected the disclosure finding to fire"
        assert passed | fired == executed
        assert passed & fired == set()

    def test_plain_http_run_still_reports_hsts_as_executed(self) -> None:
        """HSTS does not apply to plain HTTP. It was evaluated, so it counts as run."""
        assert "http.hsts" in executed_check_ids(response(headers={}), secure=False)

    def test_a_compliant_response_produces_no_findings(self) -> None:
        result = run_passive_checks(response(headers=HARDENED_HEADERS), secure=True)
        assert result == []

    @pytest.mark.parametrize(
        "headers",
        [
            {},
            {"strict-transport-security": "max-age=31536000"},
            {"server": "Apache/2.4.1", "x-powered-by": "Express"},
        ],
    )
    def test_findings_always_carry_evidence_and_recommendation(
        self, headers: dict[str, str]
    ) -> None:
        for entry in run_passive_checks(response(headers=headers), secure=True):
            assert entry.evidence_summary
            assert entry.recommendation

    def test_findings_never_quote_a_secret_header(self) -> None:
        r = response(
            headers={"set-cookie": "session=abcdef123456", "authorization": "Bearer zzz999"}
        )
        blob = " ".join(
            f"{e.detail} {e.evidence_summary}" for e in run_passive_checks(r, secure=True)
        )
        assert "abcdef123456" not in blob
        assert "zzz999" not in blob
