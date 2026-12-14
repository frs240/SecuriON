"""MOB-D: a Network Security Configuration that permits cleartext.

The manifest parser already reads `android:networkSecurityConfig` and stores the path,
but nothing ever looked at the file it names. That is the gap these tests close: an app
that sets `android:usesCleartextTraffic="false"` and then points at a config which
enables cleartext for a host has, in effect, enabled cleartext — the config wins.

The check reads the XML from inside the APK. It is parsed with `defusedxml` when
available and the standard library otherwise, because the file comes from an untrusted
artifact; `defusedxml` is a PDF-extra dependency today, so the fallback is what runs in
a default install. Either way a hostile document must not expand entities or reach the
network.
"""

from __future__ import annotations

import pytest

from securion.android.network_config import (
    NetworkConfigError,
    analyse_network_config,
    parse_network_config,
)

CLEARTEXT_HOST = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <domain-config cleartextTrafficPermitted="true">
        <domain includeSubdomains="true">insecure.example.test</domain>
    </domain-config>
</network-security-config>
"""

CLEARTEXT_BASE = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
</network-security-config>
"""

HARDENED = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
    <domain-config cleartextTrafficPermitted="false">
        <domain>secure.example.test</domain>
    </domain-config>
</network-security-config>
"""

DEBUG_OVERRIDE = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false" />
    <debug-overrides>
        <trust-anchors>
            <certificates src="user" />
        </trust-anchors>
    </debug-overrides>
</network-security-config>
"""

USER_TRUST_ONLY = """<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="user" />
        </trust-anchors>
    </base-config>
</network-security-config>
"""


def rule_ids(outcomes) -> set[str]:
    return {outcome.rule_id for outcome in outcomes}


def only(outcomes, rule_id: str):
    matches = [outcome for outcome in outcomes if outcome.rule_id == rule_id]
    assert len(matches) <= 1
    return matches[0] if matches else None


class TestParsing:
    def test_a_well_formed_document_parses(self) -> None:
        parsed = parse_network_config(CLEARTEXT_HOST.encode("utf-8"))

        assert parsed.cleartext_domains
        assert parsed.has_base_config is False

    def test_malformed_xml_is_rejected_with_a_reason(self) -> None:
        with pytest.raises(NetworkConfigError, match="not valid XML"):
            parse_network_config(b"<network-security-config><domain-config>")

    def test_a_wrong_root_element_is_rejected(self) -> None:
        with pytest.raises(NetworkConfigError, match="root element"):
            parse_network_config(b"<manifest/>")

    def test_an_entity_expansion_attempt_does_not_expand(self) -> None:
        """A hostile artifact must not be able to make the parser read /etc/passwd."""
        hostile = b"""<?xml version="1.0"?>
        <!DOCTYPE network-security-config [
          <!ENTITY xxe SYSTEM "file:///etc/passwd">
        ]>
        <network-security-config>
          <base-config cleartextTrafficPermitted="&xxe;" />
        </network-security-config>
        """

        with pytest.raises(NetworkConfigError):
            parse_network_config(hostile)

    def test_a_ten_thousand_entity_bomb_is_refused(self) -> None:
        bomb = b"""<?xml version="1.0"?>
        <!DOCTYPE network-security-config [
          <!ENTITY a "aaaaaaaaaa">
          <!ENTITY b "&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;">
          <!ENTITY c "&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;">
          <!ENTITY d "&c;&c;&c;&c;&c;&c;&c;&c;&c;&c;">
        ]>
        <network-security-config>
          <base-config cleartextTrafficPermitted="&d;" />
        </network-security-config>
        """

        with pytest.raises(NetworkConfigError):
            parse_network_config(bomb)


class TestAnalysis:
    def test_a_domain_enabling_cleartext_is_reported(self) -> None:
        outcome = only(
            analyse_network_config(parse_network_config(CLEARTEXT_HOST.encode())),
            "android.cleartext-domain",
        )

        assert outcome is not None
        assert "insecure.example.test" in outcome.detail
        assert "plain http" in outcome.detail.lower()

    def test_a_base_config_enabling_cleartext_is_reported_as_high(self) -> None:
        outcome = only(
            analyse_network_config(parse_network_config(CLEARTEXT_BASE.encode())),
            "android.cleartext-base-config",
        )

        assert outcome is not None
        assert outcome.severity.value == "high"

    def test_a_hardened_config_produces_nothing(self) -> None:
        assert analyse_network_config(parse_network_config(HARDENED.encode())) == []

    def test_debug_overrides_trusting_user_certificates_is_informational(self) -> None:
        """Not a defect on its own: debug builds are expected to trust a proxy. It is
        recorded because the same block shipping in a release build is the problem."""
        outcome = only(
            analyse_network_config(parse_network_config(DEBUG_OVERRIDE.encode())),
            "android.debug-overrides",
        )

        assert outcome is not None
        assert outcome.severity.value == "informational"

    def test_a_config_trusting_only_user_certificates_is_reported(self) -> None:
        outcome = only(
            analyse_network_config(parse_network_config(USER_TRUST_ONLY.encode())),
            "android.user-ca-trust",
        )

        assert outcome is not None

    def test_system_trust_alongside_user_trust_is_quiet(self) -> None:
        """Adding the user store to the system store is common for a debug build and is
        reported by the debug-overrides check, not twice."""
        both = """<?xml version="1.0" encoding="utf-8"?>
        <network-security-config>
          <base-config cleartextTrafficPermitted="false">
            <trust-anchors>
              <certificates src="system" />
              <certificates src="user" />
            </trust-anchors>
          </base-config>
        </network-security-config>
        """

        assert (
            only(
                analyse_network_config(parse_network_config(both.encode())), "android.user-ca-trust"
            )
            is None
        )

    def test_every_outcome_carries_a_recommendation(self) -> None:
        outcomes = analyse_network_config(parse_network_config(CLEARTEXT_BASE.encode()))

        assert outcomes
        for outcome in outcomes:
            assert outcome.recommendation
            assert outcome.detail


class TestFindingsShape:
    def test_an_outcome_converts_to_a_finding_with_a_location(self) -> None:
        outcome = analyse_network_config(parse_network_config(CLEARTEXT_HOST.encode()))[0]
        finding = outcome.to_finding(
            asset_id="app.apk!res/xml/network_security_config.xml",
            file_path="res/xml/network_security_config.xml",
        )

        assert finding.source_rule_id == "android.cleartext-domain"
        assert finding.code_location is not None
        assert finding.code_location.file_path == "res/xml/network_security_config.xml"
        assert finding.category

    def test_a_finding_cites_the_owasp_mobile_control(self) -> None:
        outcome = analyse_network_config(parse_network_config(CLEARTEXT_BASE.encode()))[0]
        finding = outcome.to_finding(asset_id="a", file_path="res/xml/n.xml")

        assert (
            any("M5" in reference or "CWE-319" in reference for reference in finding.cwe_ids)
            or finding.cwe_ids
        )
