"""Scope model and policy gate tests (docs/CLI_AND_DATA_CONTRACTS.md section 3, PRD FR-03)."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
import yaml
from pydantic import ValidationError

from securion.core.scope import (
    Authorization,
    Limits,
    PolicyGate,
    PolicyViolation,
    Profile,
    Scope,
    ScopeTarget,
)

FUTURE = datetime.now(UTC) + timedelta(days=30)
PAST = datetime.now(UTC) - timedelta(days=1)


def make_scope(**overrides: object) -> Scope:
    base: dict[str, object] = {
        "authorization": Authorization(
            acknowledged=True,
            owner="Lab owner",
            purpose="Authorized lab assessment",
            expires_at=FUTURE,
        ),
        "targets": [
            ScopeTarget(
                scheme="https", host="staging.example.test", ports=[443], path_prefixes=["/"]
            )
        ],
        "limits": Limits(),
    }
    base.update(overrides)
    return Scope(**base)  # type: ignore[arg-type]


class TestScopeTarget:
    def test_host_is_lowercased_and_normalised(self) -> None:
        t = ScopeTarget(scheme="https", host="STAGING.Example.TEST")
        assert t.host == "staging.example.test"

    def test_scheme_restricted_to_http_or_https(self) -> None:
        with pytest.raises(ValidationError):
            ScopeTarget(scheme="file", host="example.test")

    def test_ports_validated(self) -> None:
        with pytest.raises(ValidationError):
            ScopeTarget(scheme="https", host="example.test", ports=[0])
        with pytest.raises(ValidationError):
            ScopeTarget(scheme="https", host="example.test", ports=[70000])

    def test_host_syntax_validated(self) -> None:
        with pytest.raises(ValidationError):
            ScopeTarget(scheme="https", host="not a host")


class TestAuthorization:
    def test_unacknowledged_authorization_blocks_active_tests(self) -> None:
        scope = make_scope(
            authorization=Authorization(
                acknowledged=False, owner="x", purpose="y", expires_at=FUTURE
            )
        )
        with pytest.raises(PolicyViolation, match="authorization"):
            PolicyGate(scope).require_active_allowed()

    def test_expired_authorization_blocks_active_tests(self) -> None:
        scope = make_scope(
            authorization=Authorization(acknowledged=True, owner="x", purpose="y", expires_at=PAST)
        )
        with pytest.raises(PolicyViolation, match="expired"):
            PolicyGate(scope).require_active_allowed()

    def test_valid_authorization_allows_active_tests(self) -> None:
        PolicyGate(make_scope()).require_active_allowed()


class TestHostPolicy:
    def test_exact_host_allowed(self) -> None:
        gate = PolicyGate(make_scope())
        assert gate.check_url("https://staging.example.test/") is True

    def test_other_host_denied(self) -> None:
        gate = PolicyGate(make_scope())
        with pytest.raises(PolicyViolation, match="host"):
            gate.check_url("https://evil.example.com/")

    def test_subdomain_denied_when_not_enabled(self) -> None:
        gate = PolicyGate(make_scope())
        with pytest.raises(PolicyViolation):
            gate.check_url("https://api.staging.example.test/")

    def test_subdomain_allowed_when_enabled(self) -> None:
        scope = make_scope(
            targets=[
                ScopeTarget(
                    scheme="https",
                    host="staging.example.test",
                    ports=[443],
                    include_subdomains=True,
                )
            ]
        )
        assert PolicyGate(scope).check_url("https://api.staging.example.test/") is True

    def test_suffix_confusion_host_denied(self) -> None:
        """notstaging.example.test.attacker.com must not match staging.example.test."""
        scope = make_scope(
            targets=[
                ScopeTarget(
                    scheme="https",
                    host="staging.example.test",
                    ports=[443],
                    include_subdomains=True,
                )
            ]
        )
        with pytest.raises(PolicyViolation):
            PolicyGate(scope).check_url("https://staging.example.test.attacker.com/")


class TestSchemePortPathPolicy:
    def test_wrong_scheme_denied(self) -> None:
        gate = PolicyGate(make_scope())
        with pytest.raises(PolicyViolation, match="scheme"):
            gate.check_url("http://staging.example.test/")

    def test_wrong_port_denied(self) -> None:
        gate = PolicyGate(make_scope())
        with pytest.raises(PolicyViolation, match="port"):
            gate.check_url("https://staging.example.test:8443/")

    def test_default_port_inferred_from_scheme(self) -> None:
        scope = make_scope(
            targets=[ScopeTarget(scheme="http", host="127.0.0.1", ports=[80], path_prefixes=["/"])]
        )
        assert PolicyGate(scope).check_url("http://127.0.0.1/") is True

    def test_path_outside_prefix_denied(self) -> None:
        scope = make_scope(
            targets=[
                ScopeTarget(
                    scheme="https",
                    host="staging.example.test",
                    ports=[443],
                    path_prefixes=["/app"],
                )
            ]
        )
        with pytest.raises(PolicyViolation, match="path"):
            PolicyGate(scope).check_url("https://staging.example.test/other")

    def test_path_prefix_is_segment_aware(self) -> None:
        """'/app' must match '/app/x' but not '/application'."""
        scope = make_scope(
            targets=[
                ScopeTarget(
                    scheme="https",
                    host="staging.example.test",
                    ports=[443],
                    path_prefixes=["/app"],
                )
            ]
        )
        gate = PolicyGate(scope)
        assert gate.check_url("https://staging.example.test/app/x") is True
        with pytest.raises(PolicyViolation):
            gate.check_url("https://staging.example.test/application")

    def test_loopback_lab_target_allowed(self) -> None:
        """Local labs must remain testable (AGENTS.md)."""
        scope = make_scope(
            targets=[
                ScopeTarget(scheme="http", host="127.0.0.1", ports=[8000], path_prefixes=["/"])
            ]
        )
        assert PolicyGate(scope).check_url("http://127.0.0.1:8000/") is True


class TestExclusions:
    def test_excluded_path_denied(self) -> None:
        scope = make_scope(exclusions={"paths": ["/admin/delete"]})
        with pytest.raises(PolicyViolation, match="exclud"):
            PolicyGate(scope).check_url("https://staging.example.test/admin/delete")

    def test_excluded_path_prefix_denied(self) -> None:
        scope = make_scope(exclusions={"paths": ["/admin"]})
        with pytest.raises(PolicyViolation, match="exclud"):
            PolicyGate(scope).check_url("https://staging.example.test/admin/users")

    def test_excluded_host_denied(self) -> None:
        scope = make_scope(
            targets=[
                ScopeTarget(
                    scheme="https",
                    host="staging.example.test",
                    ports=[443],
                    include_subdomains=True,
                )
            ],
            exclusions={"hosts": ["payments.staging.example.test"]},
        )
        with pytest.raises(PolicyViolation, match="exclud"):
            PolicyGate(scope).check_url("https://payments.staging.example.test/")


class TestRedirectPolicy:
    def test_in_scope_redirect_allowed(self) -> None:
        gate = PolicyGate(make_scope())
        assert (
            gate.check_redirect("https://staging.example.test/a", "https://staging.example.test/b")
            is True
        )

    def test_out_of_scope_redirect_blocked(self) -> None:
        gate = PolicyGate(make_scope())
        with pytest.raises(PolicyViolation, match="redirect"):
            gate.check_redirect("https://staging.example.test/a", "https://evil.example.com/b")


class TestRequestBudget:
    def test_budget_consumed_and_enforced(self) -> None:
        scope = make_scope(limits=Limits(max_requests=2))
        gate = PolicyGate(scope)
        gate.check_url("https://staging.example.test/1")
        gate.check_url("https://staging.example.test/2")
        with pytest.raises(PolicyViolation, match="budget"):
            gate.check_url("https://staging.example.test/3")

    def test_denied_request_does_not_consume_budget(self) -> None:
        scope = make_scope(limits=Limits(max_requests=1))
        gate = PolicyGate(scope)
        with pytest.raises(PolicyViolation):
            gate.check_url("https://evil.example.com/")
        assert gate.check_url("https://staging.example.test/") is True

    def test_limits_have_conservative_defaults(self) -> None:
        lim = Limits()
        assert lim.max_requests <= 1000
        assert lim.max_concurrency <= 2
        assert lim.requests_per_second <= 2
        assert lim.max_redirects <= 5

    def test_limits_reject_non_positive_values(self) -> None:
        with pytest.raises(ValidationError):
            Limits(max_requests=0)
        with pytest.raises(ValidationError):
            Limits(requests_per_second=0)


class TestProfilePolicy:
    def test_static_profile_forbids_network(self) -> None:
        scope = make_scope()
        with pytest.raises(PolicyViolation, match="static"):
            PolicyGate(scope).require_network_allowed(Profile.STATIC)

    def test_passive_profile_allows_network_without_active_authorization(self) -> None:
        scope = make_scope(
            authorization=Authorization(
                acknowledged=False, owner="x", purpose="y", expires_at=FUTURE
            )
        )
        PolicyGate(scope).require_network_allowed(Profile.PASSIVE)

    def test_standard_profile_requires_authorization(self) -> None:
        scope = make_scope(
            authorization=Authorization(
                acknowledged=False, owner="x", purpose="y", expires_at=FUTURE
            )
        )
        with pytest.raises(PolicyViolation, match="authorization"):
            PolicyGate(scope).require_network_allowed(Profile.STANDARD)

    def test_forbidden_category_always_denied(self) -> None:
        """A scope claiming an intrinsically forbidden category is rejected outright."""
        with pytest.raises(ValidationError, match="forbidden"):
            make_scope(allowed_categories=["passive_http", "brute_force"])

    def test_user_forbidden_category_cannot_be_allowed(self) -> None:
        with pytest.raises(ValidationError, match="forbidden"):
            make_scope(
                allowed_categories=["passive_http", "custom_thing"],
                forbidden_categories=["custom_thing"],
            )


class TestScopeLoading:
    def test_loads_documented_yaml_shape(self) -> None:
        doc = {
            "authorization": {
                "acknowledged": True,
                "owner": "Project owner",
                "purpose": "Authorized staging assessment",
                "expires_at": "2099-12-31T23:59:00Z",
            },
            "targets": [
                {
                    "scheme": "https",
                    "host": "staging.example.test",
                    "ports": [443],
                    "path_prefixes": ["/"],
                    "include_subdomains": False,
                }
            ],
            "exclusions": {"hosts": ["payments.example"], "paths": ["/admin/destructive"]},
            "limits": {
                "max_requests": 500,
                "max_concurrency": 2,
                "requests_per_second": 1,
                "max_duration_seconds": 900,
                "max_redirects": 3,
            },
            "allowed_categories": ["passive_http", "headers"],
            "forbidden_categories": ["denial_of_service"],
        }
        scope = Scope.from_yaml(yaml.safe_dump(doc))
        assert scope.targets[0].host == "staging.example.test"
        assert scope.limits.max_requests == 500

    def test_contradictory_include_exclude_rejected(self) -> None:
        doc = {
            "authorization": {
                "acknowledged": True,
                "owner": "o",
                "purpose": "p",
                "expires_at": "2099-12-31T23:59:00Z",
            },
            "targets": [{"scheme": "https", "host": "a.example", "ports": [443]}],
            "exclusions": {"hosts": ["a.example"]},
        }
        with pytest.raises(ValidationError, match="contradict"):
            Scope.from_yaml(yaml.safe_dump(doc))

    def test_empty_targets_rejected(self) -> None:
        doc = {
            "authorization": {
                "acknowledged": True,
                "owner": "o",
                "purpose": "p",
                "expires_at": "2099-12-31T23:59:00Z",
            },
            "targets": [],
        }
        with pytest.raises(ValidationError):
            Scope.from_yaml(yaml.safe_dump(doc))

    def test_invalid_expiry_rejected_with_actionable_message(self) -> None:
        doc = {
            "authorization": {
                "acknowledged": True,
                "owner": "o",
                "purpose": "p",
                "expires_at": "not-a-date",
            },
            "targets": [{"scheme": "https", "host": "a.example", "ports": [443]}],
        }
        with pytest.raises(ValidationError):
            Scope.from_yaml(yaml.safe_dump(doc))


class TestBudgetChargedExactlyOnce:
    """A redirect hop is one request. Charging it twice halved every budget."""

    def test_check_url_charges_one_unit(self) -> None:
        gate = PolicyGate(make_scope(limits=Limits(max_requests=5)))
        gate.check_url("https://staging.example.test/a")
        assert gate.requests_made == 1

    def test_check_redirect_does_not_charge(self) -> None:
        gate = PolicyGate(make_scope(limits=Limits(max_requests=5)))
        gate.check_redirect("https://staging.example.test/a", "https://staging.example.test/b")
        assert gate.requests_made == 0

    def test_a_redirect_hop_totals_one_unit(self) -> None:
        """Validate the hop, then charge once for issuing it."""
        gate = PolicyGate(make_scope(limits=Limits(max_requests=5)))
        gate.check_redirect("https://staging.example.test/a", "https://staging.example.test/b")
        gate.check_url("https://staging.example.test/b")
        assert gate.requests_made == 1

    def test_redirect_still_validates_scope_rules(self) -> None:
        gate = PolicyGate(make_scope(limits=Limits(max_requests=5)))
        with pytest.raises(PolicyViolation, match="redirect"):
            gate.check_redirect("https://staging.example.test/a", "https://evil.example.com/b")

    def test_refused_hop_does_not_charge(self) -> None:
        gate = PolicyGate(make_scope(limits=Limits(max_requests=5)))
        with pytest.raises(PolicyViolation):
            gate.check_url("https://evil.example.com/")
        assert gate.requests_made == 0
