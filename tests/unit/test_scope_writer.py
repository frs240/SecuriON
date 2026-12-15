"""The scope a guided web scan writes, and the limits on it.

The whole point of the file is that it records a decision a human made. These tests
hold that line: no consent, no file; nothing wider than the URL; nothing that outlives
the day.
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

import pytest

from securion import scope_writer
from securion.core.scope import Scope


class TestTargetFromUrl:
    def test_a_bare_host_becomes_one_target(self) -> None:
        target = scope_writer.target_from_url("https://example.test")

        assert target == {
            "scheme": "https",
            "host": "example.test",
            "ports": [443],
            "path_prefixes": ["/"],
            "include_subdomains": False,
        }

    def test_an_explicit_port_is_kept(self) -> None:
        assert scope_writer.target_from_url("http://127.0.0.1:8000/")["ports"] == [8000]

    def test_a_path_narrows_the_scope_rather_than_widening_it(self) -> None:
        """The operator typed `/app`; the scope must not cover the rest of the host."""
        target = scope_writer.target_from_url("https://example.test/app")

        assert target["path_prefixes"] == ["/app"]
        assert target["host"] == "example.test"

    def test_subdomains_are_never_included(self) -> None:
        """A generated scope that covered `*.example.test` would authorize hosts the
        operator never named."""
        assert (
            scope_writer.target_from_url("https://www.example.test")["include_subdomains"] is False
        )

    def test_a_file_url_is_refused_with_the_command_that_does_work(self) -> None:
        """This is what the user tried: a `file:///.../index.html` pasted as a URL.

        A local file is source, not a target with an HTTP surface, and the error has to
        name the command that handles it instead of failing later inside the scanner.
        """
        with pytest.raises(scope_writer.ScopeNotCreated, match="code scan"):
            scope_writer.target_from_url("file:///D:/project/index.html")

    def test_a_url_without_a_host_is_refused(self) -> None:
        with pytest.raises(scope_writer.ScopeNotCreated):
            scope_writer.target_from_url("https://")


class TestBuild:
    def document(self, **overrides: object) -> dict[str, object]:
        kwargs: dict[str, object] = {
            "url": "https://example.test/",
            "owner": "Lab owner",
            "purpose": "Authorized lab assessment",
        }
        kwargs.update(overrides)
        return scope_writer.build(**kwargs)  # type: ignore[arg-type]

    def test_the_result_is_a_valid_scope(self) -> None:
        """`build` validates with the real model, so this is not a second schema."""
        scope = Scope.model_validate(self.document())

        assert scope.authorization.acknowledged is True
        assert scope.targets[0].host == "example.test"

    def test_it_expires_within_the_day(self) -> None:
        scope = Scope.model_validate(self.document())
        expires = scope.authorization.expires_at
        assert expires is not None
        remaining = expires - datetime.now(UTC)

        assert remaining.total_seconds() <= scope_writer.DEFAULT_VALID_HOURS * 3600 + 60

    def test_it_grants_only_passive_categories(self) -> None:
        scope = Scope.model_validate(self.document())

        assert set(scope.allowed_categories) <= set(scope_writer.PASSIVE_CATEGORIES)

    def test_it_is_rate_limited_and_bounded(self) -> None:
        scope = Scope.model_validate(self.document())

        assert scope.limits.max_concurrency == 1
        assert scope.limits.requests_per_second <= 1
        assert scope.limits.max_requests <= 500

    def test_the_owner_and_purpose_are_recorded_verbatim(self) -> None:
        """These two fields are the only place the authorization claim is written down.
        Rewriting or defaulting them would make the file say something nobody said."""
        scope = Scope.model_validate(
            self.document(owner="  Acme Ltd  ", purpose="Pen test, ticket SEC-12 ")
        )

        assert scope.authorization.owner == "Acme Ltd"
        assert scope.authorization.purpose == "Pen test, ticket SEC-12"

    def test_an_expiry_of_zero_is_refused(self) -> None:
        with pytest.raises(scope_writer.ScopeNotCreated):
            self.document(hours=0)


class TestWrite:
    def test_the_file_says_it_was_generated_and_how_to_undo_it(self, tmp_path: Path) -> None:
        document = scope_writer.build(
            url="https://example.test/", owner="Lab", purpose="Authorized"
        )

        path = scope_writer.write(document, directory=tmp_path)
        text = path.read_text(encoding="utf-8")

        assert "delete this file" in text
        assert path.name == "securion-scope-example-test.yaml"

    def test_the_written_file_loads_as_a_scope(self, tmp_path: Path) -> None:
        """The round trip is the only check that matters: the scanner reads this file."""
        document = scope_writer.build(
            url="http://127.0.0.1:8000/", owner="Lab", purpose="Authorized"
        )
        path = scope_writer.write(document, directory=tmp_path)

        scope = Scope.from_file(path)

        assert scope.targets[0].host == "127.0.0.1"
        assert scope.targets[0].ports == [8000]
