"""TLS assessment tests (SECURITY_TEST_MATRIX.md section 3, row TLS).

TLS *testing* inspects what a server offers. It must never do so by weakening
verification for the rest of the tool: the assessment builds its own context for
the probe, and the outbound client keeps verifying (ADR-020).
"""

from __future__ import annotations

import ssl

from securion.net.tls import (
    TLS_FINDING_RULES,
    TlsObservation,
    assess_tls_observation,
    minimum_version_name,
)


def observation(**overrides: object) -> TlsObservation:
    base: dict[str, object] = {
        "host": "app.example",
        "port": 443,
        "version": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "cipher_bits": 256,
        "certificate_subject": "CN=app.example",
        "certificate_issuer": "CN=Example CA",
        "expires_in_days": 120,
        "hostname_matches": True,
        "verified": True,
        "supports_legacy_tls": False,
    }
    base.update(overrides)
    return TlsObservation(**base)  # type: ignore[arg-type]


class TestObservationShape:
    def test_records_version_cipher_and_certificate_state(self) -> None:
        obs = observation()
        assert obs.version == "TLSv1.3"
        assert obs.cipher_bits == 256
        assert obs.verified is True

    def test_never_carries_private_key_material(self) -> None:
        """Only public metadata belongs in an observation."""
        fields = TlsObservation.model_fields
        assert not any("key" in name.lower() for name in fields)

    def test_certificate_fields_hold_names_not_der_bytes(self) -> None:
        obs = observation()
        assert isinstance(obs.certificate_subject, str)


class TestFindings:
    def test_modern_verified_connection_yields_no_findings(self) -> None:
        assert assess_tls_observation(observation()) == []

    def test_flags_expired_certificate(self) -> None:
        findings = assess_tls_observation(observation(expires_in_days=-3))
        assert any(f.check_id == "tls.certificate-expired" for f in findings)
        assert any(f.check_id == "tls.certificate-expired" for f in findings)

    def test_expired_certificate_is_high_severity(self) -> None:
        from securion.models import Severity

        finding = next(
            f
            for f in assess_tls_observation(observation(expires_in_days=-1))
            if f.check_id == "tls.certificate-expired"
        )
        assert finding.severity is Severity.HIGH

    def test_expired_days_and_expired_verification_do_not_double_report(self) -> None:
        """Both signals describe one problem; the report should show it once."""
        findings = assess_tls_observation(
            observation(
                expires_in_days=-5, verified=False, failure_reason="certificate has expired"
            )
        )
        expired = [f for f in findings if f.check_id == "tls.certificate-expired"]
        assert len(expired) == 1

    def test_flags_certificate_expiring_soon(self) -> None:
        findings = assess_tls_observation(observation(expires_in_days=10))
        assert any(f.check_id == "tls.certificate-expiring" for f in findings)

    def test_far_expiry_is_not_flagged(self) -> None:
        assert assess_tls_observation(observation(expires_in_days=200)) == []

    def test_flags_hostname_mismatch(self) -> None:
        findings = assess_tls_observation(
            observation(
                hostname_matches=False,
                verified=False,
                failure_reason=f"Hostname mismatch, certificate is not valid for '{'app.example'}'.",
            )
        )
        assert any(f.check_id == "tls.hostname-mismatch" for f in findings)

    def test_flags_unverified_chain(self) -> None:
        findings = assess_tls_observation(
            observation(
                verified=False, hostname_matches=True, failure_reason="self-signed certificate"
            )
        )
        assert any(f.check_id == "tls.untrusted-chain" for f in findings)

    def test_flags_legacy_tls_support(self) -> None:
        findings = assess_tls_observation(observation(supports_legacy_tls=True))
        assert any(f.check_id == "tls.legacy-protocol" for f in findings)

    def test_legacy_finding_says_it_was_observed_not_exploited(self) -> None:
        finding = next(
            f
            for f in assess_tls_observation(observation(supports_legacy_tls=True))
            if f.check_id == "tls.legacy-protocol"
        )
        assert "observed" in finding.detail.lower() or "accepts" in finding.detail.lower()

    def test_flags_weak_cipher_bits(self) -> None:
        findings = assess_tls_observation(observation(cipher="RC4-SHA", cipher_bits=128))
        assert any(f.check_id == "tls.weak-cipher" for f in findings)

    def test_strong_cipher_is_not_flagged(self) -> None:
        assert assess_tls_observation(observation(cipher_bits=256)) == []

    def test_every_rule_has_a_category_and_recommendation(self) -> None:
        for rule in TLS_FINDING_RULES:
            assert rule.category
            assert rule.recommendation

    def test_findings_never_contain_a_certificate_body(self) -> None:
        """An observation holds names only; a finding must not grow a DER blob."""
        for finding in assess_tls_observation(
            observation(
                verified=False, hostname_matches=False, failure_reason="self-signed certificate"
            )
        ):
            assert "BEGIN CERTIFICATE" not in finding.detail


class TestMinimumVersion:
    def test_reports_the_probe_floor(self) -> None:
        assert minimum_version_name(ssl.TLSVersion.TLSv1_2) == "TLSv1.2"

    def test_unknown_version_does_not_raise(self) -> None:
        assert isinstance(minimum_version_name(None), str)


class TestCipherStrengthJudgedByName:
    """`ssl.cipher()` reports the symmetric key size, not the security level.
    AES-128-GCM and RC4 both report 128. Judging by bit count alone flagged
    TLS_AES_128_GCM_SHA256 on www.python.org as weak: a false positive that
    would train an operator to ignore this rule."""

    def test_aes_128_gcm_is_not_weak(self) -> None:
        from securion.net.tls import cipher_strength_note

        assert cipher_strength_note("TLS_AES_128_GCM_SHA256", 128) is None

    def test_aes_256_gcm_is_not_weak(self) -> None:
        from securion.net.tls import cipher_strength_note

        assert cipher_strength_note("TLS_AES_256_GCM_SHA384", 256) is None

    def test_ecdhe_aes128_gcm_is_not_weak(self) -> None:
        from securion.net.tls import cipher_strength_note

        assert cipher_strength_note("ECDHE-RSA-AES128-GCM-SHA256", 128) is None

    def test_rc4_is_weak(self) -> None:
        from securion.net.tls import cipher_strength_note

        assert cipher_strength_note("RC4-SHA", 128)

    def test_3des_is_weak(self) -> None:
        from securion.net.tls import cipher_strength_note

        assert cipher_strength_note("DES-CBC3-SHA", 112)

    def test_null_and_export_ciphers_are_weak(self) -> None:
        from securion.net.tls import cipher_strength_note

        assert cipher_strength_note("NULL-SHA", 0)
        assert cipher_strength_note("EXP-RC4-MD5", 40)

    def test_assessment_does_not_flag_aes128(self) -> None:
        findings = assess_tls_observation(
            observation(cipher="TLS_AES_128_GCM_SHA256", cipher_bits=128)
        )
        assert findings == []

    def test_assessment_flags_rc4(self) -> None:
        findings = assess_tls_observation(observation(cipher="RC4-SHA", cipher_bits=128))
        assert any(f.check_id == "tls.weak-cipher" for f in findings)


class TestVerificationFailureIsDescribedAccurately:
    """A failed verification must be attributed to what OpenSSL reported, not to a
    guessed cause. Attributing every failure to hostname mismatch was wrong for a
    self-signed certificate."""

    def test_self_signed_is_not_reported_as_hostname_mismatch(self) -> None:
        findings = assess_tls_observation(
            observation(
                verified=False, hostname_matches=True, failure_reason="self-signed certificate"
            )
        )
        assert not any(f.check_id == "tls.hostname-mismatch" for f in findings)
        assert any(f.check_id == "tls.untrusted-chain" for f in findings)

    def test_self_signed_detail_quotes_the_reason(self) -> None:
        finding = next(
            f
            for f in assess_tls_observation(
                observation(
                    verified=False, hostname_matches=True, failure_reason="self-signed certificate"
                )
            )
            if f.check_id == "tls.untrusted-chain"
        )
        assert "self-signed" in finding.evidence_summary

    def test_real_hostname_mismatch_is_still_reported(self) -> None:
        findings = assess_tls_observation(
            observation(
                verified=False,
                hostname_matches=False,
                failure_reason="Hostname mismatch, certificate is not valid for 'wrong.host.example'.",
            )
        )
        assert any(f.check_id == "tls.hostname-mismatch" for f in findings)

    def test_expired_verification_failure_maps_to_the_expiry_rule(self) -> None:
        findings = assess_tls_observation(
            observation(verified=False, failure_reason="certificate has expired")
        )
        assert any(f.check_id == "tls.certificate-expired" for f in findings)

    def test_observation_carries_the_failure_reason(self) -> None:
        assert observation(failure_reason="self-signed certificate").failure_reason
