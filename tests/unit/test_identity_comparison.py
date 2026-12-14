"""WEB-B: comparing what two authorised identities can see.

IDOR, BOLA and BFLA are all the same question — does identity B see something belonging
to identity A — and answering it needs exactly two things: two sets of credentials the
operator is authorised to use, and the same request sent with each.

What this does **not** do:

- it does not guess, brute-force or enumerate an identifier. The operator supplies the
  URLs; the check compares responses to them;
- it does not send a credential the operator did not hand over. The headers come from a
  file the user writes, and that file is their engagement's, not the repository's;
- it does not claim to have tested authorization in general. It reports the specific
  pairs whose responses differ, which is a reproducible observation, and leaves the
  business rule to a human.

Safety: every request goes through the same policy gate as any other, so both identities
are bounded by the scope, the budget and the rate limit. Comparison is over status,
length and a body hash — never the body itself, because a body can carry another user's
personal data.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from securion.models import Severity
from securion.net.http_client import Response
from securion.net.identity import (
    Identity,
    IdentitySet,
    compare_identities,
    load_identities,
)


def response(status: int = 200, body: str = "", headers: dict[str, str] | None = None) -> Response:
    return Response(
        url="https://app.test/object/1",
        status=status,
        headers=headers or {},
        body=body.encode("utf-8"),
    )


class FakeClient:
    """Returns a canned response per header set, and records every request."""

    def __init__(self, by_identity: dict[str | None, Response]) -> None:
        self._by_identity = by_identity
        self.calls: list[tuple[str, dict[str, str] | None]] = []

    def get(self, url: str, *, headers: dict[str, str] | None = None) -> Response:
        self.calls.append((url, headers))
        key = None
        if headers:
            key = headers.get("Authorization") or headers.get("Cookie")
        if key is not None and key in self._by_identity:
            return self._by_identity[key]
        if None in self._by_identity:
            return self._by_identity[None]
        raise AssertionError(f"no canned response for identity {key!r}")


class TestIdentitySet:
    def test_two_identities_are_required_for_a_comparison(self) -> None:
        """One identity cannot corroborate anything about authorization."""
        with pytest.raises(ValueError, match="at least two"):
            IdentitySet(
                identities=[Identity(name="only", headers={"Authorization": "Bearer a"})],
                urls=["https://app.test/object/1"],
            )

    def test_an_identity_without_headers_is_rejected(self) -> None:
        with pytest.raises(ValueError, match="headers"):
            Identity(name="empty", headers={})

    def test_a_credential_is_never_exported_in_the_summary(self) -> None:
        """The value is what makes the request; it must not reach a report."""
        identity = Identity(name="user-a", headers={"Authorization": "Bearer super-secret"})
        payload = identity.to_dict()

        assert payload["name"] == "user-a"
        assert "super-secret" not in str(payload)
        assert payload["header_names"] == ["Authorization"]

    def test_at_least_one_url_is_required(self) -> None:
        with pytest.raises(ValueError, match="url"):
            IdentitySet(
                identities=[
                    Identity(name="a", headers={"Cookie": "s=1"}),
                    Identity(name="b", headers={"Cookie": "s=2"}),
                ],
                urls=[],
            )


class TestComparison:
    def test_identical_responses_are_not_a_finding(self) -> None:
        """Two users seeing the same public page is normal and must not fire."""
        client = FakeClient(
            {
                "Bearer a": response(status=200, body="public"),
                "Bearer b": response(status=200, body="public"),
            }
        )
        comparison = compare_identities(
            IdentitySet(
                identities=[
                    Identity(name="a", headers={"Authorization": "Bearer a"}),
                    Identity(name="b", headers={"Authorization": "Bearer b"}),
                ],
                urls=["https://app.test/object/1"],
            ),
            client=client,
        )

        assert comparison.findings == []

    def test_a_second_identity_seeing_the_same_object_is_reported(self) -> None:
        """The IDOR shape: B gets 200 with content where A also gets 200, and the
        response is not a public page both are entitled to."""
        client = FakeClient(
            {
                "Bearer a": response(status=200, body='{"owner": "a"}'),
                "Bearer b": response(status=200, body='{"owner": "a"}'),
            }
        )
        comparison = compare_identities(
            IdentitySet(
                identities=[
                    Identity(name="a", headers={"Authorization": "Bearer a"}),
                    Identity(name="b", headers={"Authorization": "Bearer b"}),
                ],
                urls=["https://app.test/object/1"],
                # The operator states whose object this is, so the check is not guessing.
                owner="a",
            ),
            client=client,
        )

        assert len(comparison.findings) == 1
        finding = comparison.findings[0]
        assert finding.rule_id == "http.bola-shared-object"
        assert finding.severity in {Severity.HIGH, Severity.CRITICAL}

    def test_a_denied_second_identity_is_the_correct_behaviour(self) -> None:
        client = FakeClient(
            {
                "Bearer a": response(status=200, body='{"owner": "a"}'),
                "Bearer b": response(status=403, body="forbidden"),
            }
        )
        comparison = compare_identities(
            IdentitySet(
                identities=[
                    Identity(name="a", headers={"Authorization": "Bearer a"}),
                    Identity(name="b", headers={"Authorization": "Bearer b"}),
                ],
                urls=["https://app.test/object/1"],
                owner="a",
            ),
            client=client,
        )

        assert comparison.findings == []

    def test_a_second_identity_error_is_not_reported_as_a_vulnerability(self) -> None:
        """A 500 says the app is broken, not that authorization failed open."""
        client = FakeClient(
            {
                "Bearer a": response(status=200, body="ok"),
                "Bearer b": response(status=500, body="boom"),
            }
        )
        comparison = compare_identities(
            IdentitySet(
                identities=[
                    Identity(name="a", headers={"Authorization": "Bearer a"}),
                    Identity(name="b", headers={"Authorization": "Bearer b"}),
                ],
                urls=["https://app.test/object/1"],
            ),
            client=client,
        )

        assert comparison.findings == []
        assert any("500" in note or "server error" in note.lower() for note in comparison.notes)

    def test_a_second_identity_escalating_to_an_admin_path_is_reported(self) -> None:
        """BFLA: the path itself says the operation is privileged."""
        client = FakeClient(
            {
                "Bearer a": response(status=200, body="admin panel"),
                "Bearer b": response(status=200, body="admin panel"),
            }
        )
        comparison = compare_identities(
            IdentitySet(
                identities=[
                    Identity(name="a", headers={"Authorization": "Bearer a"}),
                    Identity(name="b", headers={"Authorization": "Bearer b"}),
                ],
                urls=["https://app.test/admin/users"],
            ),
            client=client,
        )

        assert any(f.rule_id == "http.bfla-privileged-path" for f in comparison.findings)

    def test_both_identities_are_limited_by_the_same_gate(self) -> None:
        """The check makes two requests per URL; the budget must see both."""
        client = FakeClient({None: response(status=200, body="x")})
        comparison = compare_identities(
            IdentitySet(
                identities=[
                    Identity(name="a", headers={"Authorization": "Bearer a"}),
                    Identity(name="b", headers={"Authorization": "Bearer b"}),
                ],
                urls=["https://app.test/one", "https://app.test/two"],
            ),
            client=client,
        )

        assert len(client.calls) == 4
        assert len(comparison.requests_made) == 4

    def test_the_report_never_carries_a_response_body(self) -> None:
        """A body can hold another user's data; only a hash and a size are kept."""
        client = FakeClient(
            {
                "Bearer a": response(status=200, body='{"email": "victim@example.test"}'),
                "Bearer b": response(status=200, body='{"email": "victim@example.test"}'),
            }
        )
        comparison = compare_identities(
            IdentitySet(
                identities=[
                    Identity(name="a", headers={"Authorization": "Bearer a"}),
                    Identity(name="b", headers={"Authorization": "Bearer b"}),
                ],
                urls=["https://app.test/object/1"],
            ),
            client=client,
        )
        payload = comparison.to_dict()

        assert "victim@example.test" not in str(payload)

    def test_a_body_only_in_one_response_is_recorded_as_a_difference(self) -> None:
        client = FakeClient(
            {
                "Bearer a": response(status=200, body=""),
                "Bearer b": response(status=200, body="secret content"),
            }
        )
        comparison = compare_identities(
            IdentitySet(
                identities=[
                    Identity(name="a", headers={"Authorization": "Bearer a"}),
                    Identity(name="b", headers={"Authorization": "Bearer b"}),
                ],
                urls=["https://app.test/object/1"],
            ),
            client=client,
        )

        assert comparison.observations
        assert comparison.observations[0]["body_differs"] is True


class TestLoadingIdentities:
    def test_identities_load_from_a_yaml_file(self, tmp_path: Path) -> None:
        path = tmp_path / "identities.yaml"
        path.write_text(
            "identities:\n"
            "  - name: user-a\n"
            "    headers:\n"
            '      Authorization: "Bearer token-a"\n'
            "  - name: user-b\n"
            "    headers:\n"
            '      Authorization: "Bearer token-b"\n'
            "urls:\n"
            '  - "https://app.test/object/1"\n'
            'owner: "user-a"\n',
            encoding="utf-8",
        )

        loaded = load_identities(path)

        assert [i.name for i in loaded.identities] == ["user-a", "user-b"]
        assert loaded.urls == ["https://app.test/object/1"]
        assert loaded.owner == "user-a"

    def test_a_missing_file_is_an_error_naming_the_path(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="not found"):
            load_identities(tmp_path / "absent.yaml")

    def test_a_file_with_one_identity_is_rejected(self, tmp_path: Path) -> None:
        path = tmp_path / "one.yaml"
        path.write_text(
            "identities:\n"
            "  - name: only\n"
            "    headers:\n"
            '      Authorization: "Bearer a"\n'
            'urls: ["https://app.test/x"]\n',
            encoding="utf-8",
        )

        with pytest.raises(ValueError, match="at least two"):
            load_identities(path)

    def test_a_credential_value_is_not_written_to_the_notes(self, tmp_path: Path) -> None:
        path = tmp_path / "identities.yaml"
        path.write_text(
            "identities:\n"
            "  - name: a\n"
            "    headers:\n"
            '      Authorization: "Bearer TOPSECRET"\n'
            "  - name: b\n"
            "    headers:\n"
            '      Authorization: "Bearer OTHER"\n'
            'urls: ["https://app.test/x"]\n',
            encoding="utf-8",
        )

        loaded = load_identities(path)

        assert "TOPSECRET" not in str(loaded.to_dict())
