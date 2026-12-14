"""Web checks for WEB-A, WEB-D and WEB-G that a passive response can support.

Each test fixes both directions: the check fires on the vulnerable shape and stays quiet
on the compliant one. A check that only ever fires is worse than no check, because it
teaches the operator to ignore output.

Positive cases state their precondition. HSTS on plain HTTP, mixed content on an HTTP
page, and a CSRF hint on a form with no fields are all cases where the honest answer is
silence.
"""

from __future__ import annotations

from securion.models import Confidence, Severity, ValidationStatus
from securion.net.http_client import Response
from securion.net.web_checks import (
    EXTRA_CHECK_IDS,
    check_transport,
    check_web_a,
    check_web_d,
)


def response(
    *,
    url: str = "https://app.test/",
    status: int = 200,
    headers: dict[str, str] | None = None,
    body: str = "",
) -> Response:
    return Response(
        url=url,
        status=status,
        headers=headers or {},
        body=body.encode("utf-8"),
    )


def ids(outcomes) -> set[str]:
    return {outcome.check_id for outcome in outcomes}


def only(outcomes, check_id: str):
    matches = [outcome for outcome in outcomes if outcome.check_id == check_id]
    assert len(matches) <= 1, f"{check_id} fired {len(matches)} times"
    return matches[0] if matches else None


class TestTransport:
    def test_mixed_content_is_reported_on_an_https_page(self) -> None:
        outcome = only(
            check_transport(
                response(body='<script src="http://cdn.test/lib.js"></script>'),
                secure=True,
            ),
            "http.mixed-content",
        )

        assert outcome is not None
        assert outcome.severity is Severity.MEDIUM
        assert "cdn.test" in outcome.evidence_summary

    def test_mixed_content_is_not_reported_on_http(self) -> None:
        """On plain HTTP the whole page is cleartext; one sub-resource is not the story."""
        assert (
            only(
                check_transport(
                    response(body='<script src="http://cdn.test/lib.js"></script>'), secure=False
                ),
                "http.mixed-content",
            )
            is None
        )

    def test_an_https_page_with_only_https_resources_is_quiet(self) -> None:
        assert (
            check_transport(
                response(body='<script src="https://cdn.test/lib.js"></script>'), secure=True
            )
            == []
        )

    def test_directory_listing_is_reported(self) -> None:
        outcome = only(
            check_transport(
                response(
                    body="<html><head><title>Index of /files</title></head>"
                    '<body><a href="a.txt">a.txt</a></body></html>'
                ),
                secure=True,
            ),
            "http.directory-listing",
        )

        assert outcome is not None
        assert outcome.validation_status is ValidationStatus.CONFIRMED

    def test_a_page_merely_mentioning_index_is_quiet(self) -> None:
        assert (
            only(
                check_transport(response(body="<h1>Index of services we offer</h1>"), secure=True),
                "http.directory-listing",
            )
            is None
        )

    def test_an_exposed_env_file_is_reported(self) -> None:
        outcome = only(
            check_transport(
                response(url="https://app.test/.env", status=200, body="DB_PASSWORD=changeme\n"),
                secure=True,
            ),
            "http.exposed-configuration",
        )

        assert outcome is not None
        assert outcome.severity is Severity.HIGH

    def test_a_missing_config_file_is_quiet(self) -> None:
        assert (
            only(
                check_transport(
                    response(url="https://app.test/.env", status=404, body="Not found"), secure=True
                ),
                "http.exposed-configuration",
            )
            is None
        )

    def test_a_documentation_page_about_env_is_quiet(self) -> None:
        """The path, not the body, is what makes a config file exposed."""
        assert (
            only(
                check_transport(
                    response(url="https://app.test/docs/env", status=200, body="How to write .env"),
                    secure=True,
                ),
                "http.exposed-configuration",
            )
            is None
        )

    def test_a_default_credential_notice_is_reported_as_needs_review(self) -> None:
        outcome = only(
            check_transport(
                response(body='<p>Installation complete. The default password is "admin".</p>'),
                secure=True,
            ),
            "http.default-credential-hint",
        )

        assert outcome is not None
        assert outcome.validation_status is ValidationStatus.NEEDS_REVIEW
        assert "did not test it" in outcome.detail or "not test" in outcome.detail


class TestAuthentication:
    def test_a_password_field_over_http_is_confirmed(self) -> None:
        outcome = only(
            check_web_a(
                response(url="http://app.test/login", body='<input type="password" name="p">'),
                secure=False,
            ),
            "http.password-over-http",
        )

        assert outcome is not None
        assert outcome.severity is Severity.HIGH
        assert outcome.validation_status is ValidationStatus.CONFIRMED

    def test_a_password_field_over_https_is_quiet(self) -> None:
        assert (
            only(
                check_web_a(response(body='<input type="password" name="p">'), secure=True),
                "http.password-over-http",
            )
            is None
        )

    def test_a_post_form_without_a_token_is_flagged_for_review(self) -> None:
        outcome = only(
            check_web_a(
                response(
                    body='<form method="post" action="/transfer">'
                    '<input type="hidden" name="amount" value="10">'
                    '<input type="submit"></form>'
                ),
                secure=True,
            ),
            "http.csrf-token-absent",
        )

        assert outcome is not None
        assert outcome.confidence is Confidence.LOW
        assert outcome.validation_status is ValidationStatus.NEEDS_REVIEW

    def test_a_post_form_with_a_csrf_token_is_quiet(self) -> None:
        assert (
            only(
                check_web_a(
                    response(
                        body='<form method="post"><input type="hidden" name="csrf_token" value="x">'
                        "</form>"
                    ),
                    secure=True,
                ),
                "http.csrf-token-absent",
            )
            is None
        )

    def test_a_get_form_is_not_a_csrf_target(self) -> None:
        assert (
            only(
                check_web_a(
                    response(body='<form method="get"><input type="hidden" name="q"></form>'),
                    secure=True,
                ),
                "http.csrf-token-absent",
            )
            is None
        )

    def test_an_authenticated_response_without_no_store_is_flagged_low(self) -> None:
        outcome = only(
            check_web_a(response(headers={"Set-Cookie": "sessionid=abc; HttpOnly"}), secure=True),
            "http.cache-control-authenticated",
        )

        assert outcome is not None
        assert outcome.severity is Severity.LOW

    def test_no_store_silences_the_cache_check(self) -> None:
        assert (
            only(
                check_web_a(
                    response(headers={"Set-Cookie": "sessionid=abc", "Cache-Control": "no-store"}),
                    secure=True,
                ),
                "http.cache-control-authenticated",
            )
            is None
        )

    def test_a_response_without_a_session_cookie_is_quiet(self) -> None:
        assert (
            only(
                check_web_a(response(headers={"Set-Cookie": "theme=dark"}), secure=True),
                "http.cache-control-authenticated",
            )
            is None
        )

    def test_a_session_cookie_without_host_prefix_is_informational(self) -> None:
        outcome = only(
            check_web_a(
                response(headers={"Set-Cookie": "sessionid=abc; Secure; Path=/"}), secure=True
            ),
            "http.cookie-host-prefix",
        )

        assert outcome is not None
        assert outcome.severity is Severity.INFORMATIONAL

    def test_the_host_prefix_silences_it(self) -> None:
        assert (
            only(
                check_web_a(
                    response(headers={"Set-Cookie": "__Host-session=abc; Secure; Path=/"}),
                    secure=True,
                ),
                "http.cookie-host-prefix",
            )
            is None
        )


class TestBrowserSideInjection:
    def test_inline_handlers_without_a_csp_are_an_indicator(self) -> None:
        outcome = only(
            check_web_d(response(body='<button onclick="go()">Go</button>'), secure=True),
            "http.inline-event-handlers",
        )

        assert outcome is not None
        assert outcome.severity is Severity.LOW
        assert "no payload was sent" in outcome.detail.lower()

    def test_a_strict_script_src_silences_the_indicator(self) -> None:
        assert (
            only(
                check_web_d(
                    response(
                        headers={"Content-Security-Policy": "script-src 'self' 'nonce-abc'"},
                        body='<button onclick="go()">Go</button>',
                    ),
                    secure=True,
                ),
                "http.inline-event-handlers",
            )
            is None
        )

    def test_unsafe_inline_keeps_the_indicator(self) -> None:
        assert (
            only(
                check_web_d(
                    response(
                        headers={"Content-Security-Policy": "script-src 'unsafe-inline'"},
                        body='<button onclick="go()">Go</button>',
                    ),
                    secure=True,
                ),
                "http.inline-event-handlers",
            )
            is not None
        )

    def test_sniffable_json_is_reported(self) -> None:
        outcome = only(
            check_web_d(
                response(
                    url="https://api.test/data",
                    headers={"Content-Type": "application/json"},
                    body='{"name": "<b>hi</b>"}',
                ),
                secure=True,
            ),
            "http.sniffable-json",
        )

        assert outcome is not None
        assert outcome.severity is Severity.LOW

    def test_nosniff_silences_it(self) -> None:
        assert (
            only(
                check_web_d(
                    response(
                        headers={
                            "Content-Type": "application/json",
                            "X-Content-Type-Options": "nosniff",
                        },
                        body="{}",
                    ),
                    secure=True,
                ),
                "http.sniffable-json",
            )
            is None
        )

    def test_an_html_response_is_not_json(self) -> None:
        assert (
            only(
                check_web_d(
                    response(headers={"Content-Type": "text/html"}, body="<html></html>"),
                    secure=True,
                ),
                "http.sniffable-json",
            )
            is None
        )


class TestCheckCatalog:
    def test_every_extra_check_has_a_unique_id(self) -> None:
        assert len(set(EXTRA_CHECK_IDS)) == len(EXTRA_CHECK_IDS)

    def test_a_vulnerable_and_a_compliant_response_do_not_agree(self) -> None:
        """The whole point: the checks discriminate rather than firing on everything."""
        lax = check_transport(
            response(
                url="https://app.test/.env",
                status=200,
                body='KEY=1\n<script src="http://cdn.test/a.js"></script>',
            ),
            secure=True,
        )
        hardened = check_transport(
            response(headers={"X-Content-Type-Options": "nosniff"}), secure=True
        )

        assert ids(lax)
        assert hardened == []

    def test_every_outcome_carries_a_recommendation(self) -> None:
        outcomes = (
            check_transport(
                response(
                    url="https://app.test/.env",
                    status=200,
                    body='<script src="http://c.test/a.js"></script>'
                    '<title>Index of /x</title><a href="y">y</a>',
                ),
                secure=True,
            )
            + check_web_a(
                response(
                    url="http://a.test/",
                    body='<input type="password">',
                    headers={"Set-Cookie": "sessionid=x"},
                ),
                secure=False,
            )
            + check_web_d(response(body='<a onclick="x()">x</a>'), secure=True)
        )

        assert outcomes, "the fixture must produce findings for this test to mean anything"
        for outcome in outcomes:
            assert outcome.recommendation, outcome.check_id
            assert outcome.detail, outcome.check_id
            assert outcome.evidence_summary, outcome.check_id
