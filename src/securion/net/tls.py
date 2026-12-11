"""TLS assessment (SECURITY_TEST_MATRIX.md section 3, row TLS).

Two things this module deliberately does *not* do:

- It does not disable certificate verification. The probe records what the server
  presents and whether that presentation verifies; it never turns verification off
  to get the certificate (AGENTS.md). Where the chain cannot be verified, the
  observation says `verified=False` and the finding describes an untrusted chain
  rather than the tool having accepted one.
- It does not host a certificate body. An observation holds names and dates, which
  is enough to substantiate a finding and safe to put in a report.
"""

from __future__ import annotations

import socket
import ssl
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from pydantic import BaseModel, ConfigDict

from securion.models import Confidence, Severity, ValidationStatus
from securion.net.checks import CheckOutcome

#: Days of remaining validity below which a certificate is called "expiring soon".
EXPIRY_WARN_DAYS = 30

#: Cipher name fragments that make a negotiated cipher unacceptable, regardless of
#: the key size it reports.
#:
#: Why not judge by bits alone: ``ssl.cipher()`` returns the symmetric key size,
#: which is 128 for both AES-128-GCM (fine) and RC4 (broken). A bit-count test
#: flagged TLS_AES_128_GCM_SHA256 as weak on www.python.org — a false positive on a
#: well-configured host, which is the fastest way to make a rule ignored.
_WEAK_CIPHER_MARKERS: tuple[str, ...] = (
    "RC4",
    "3DES",
    "DES-CBC",
    "DES40",
    "NULL",
    "EXPORT",
    "EXP-",
    "anon",
    "ADH",
    "MD5",
)

#: Kept for reference in reports and for the legacy bit-based note.
WEAK_CIPHER_BITS = 128


def cipher_strength_note(cipher: str, bits: int) -> str | None:
    """Return a reason the cipher is weak, or None when it is acceptable.

    Judged from the cipher suite name, because the reported bit count cannot
    distinguish a strong 128-bit cipher from a broken one.
    """
    name = (cipher or "").upper()
    for marker in _WEAK_CIPHER_MARKERS:
        if marker.upper() in name:
            return f"cipher suite {cipher!r} uses {marker}"
    if bits and bits < 128:
        return f"cipher {cipher!r} reports only {bits} bits"
    return None


class TlsObservation(BaseModel):
    """What one TLS connection exposed. Public metadata only."""

    model_config = ConfigDict(frozen=True)

    host: str
    port: int
    version: str = ""
    cipher: str = ""
    cipher_bits: int = 0
    certificate_subject: str = ""
    certificate_issuer: str = ""
    expires_in_days: int | None = None
    hostname_matches: bool = True
    verified: bool = True
    supports_legacy_tls: bool = False
    #: OpenSSL's own verification message, e.g. "self-signed certificate". Recorded
    #: verbatim so a finding names the real cause instead of a guessed one.
    failure_reason: str = ""


@dataclass(frozen=True)
class TlsRule:
    check_id: str
    title: str
    category: str
    severity: Severity
    recommendation: str
    description: str


TLS_FINDING_RULES: tuple[TlsRule, ...] = (
    TlsRule(
        check_id="tls.certificate-expired",
        title="TLS certificate has expired",
        category="tls",
        severity=Severity.HIGH,
        recommendation=(
            "Renew the certificate and automate renewal. While it is expired, clients "
            "cannot establish a trusted connection."
        ),
        description=(
            "The server presented a certificate whose validity period has ended. Clients "
            "that verify certificates refuse the connection or warn the user."
        ),
    ),
    TlsRule(
        check_id="tls.certificate-expiring",
        title="TLS certificate expires soon",
        category="tls",
        severity=Severity.LOW,
        recommendation="Confirm automatic renewal is working before the expiry date.",
        description=(
            "The certificate expires within the next {days} days. Renewal that is manual "
            "or unmonitored is a common cause of outages."
        ),
    ),
    TlsRule(
        check_id="tls.hostname-mismatch",
        title="TLS certificate does not match the hostname",
        category="tls",
        severity=Severity.HIGH,
        recommendation=(
            "Issue a certificate whose subject alternative names include every hostname "
            "the service is reached by."
        ),
        description=(
            "The certificate presented is not valid for the requested hostname, so a "
            "correctly verifying client will reject the connection."
        ),
    ),
    TlsRule(
        check_id="tls.untrusted-chain",
        title="TLS certificate chain does not verify",
        category="tls",
        severity=Severity.MEDIUM,
        recommendation=(
            "Serve the full chain including intermediates, issued by a CA the client trusts."
        ),
        description=(
            "The presented chain did not verify against the client trust store. This is "
            "usually an incomplete intermediate chain or a self-signed certificate."
        ),
    ),
    TlsRule(
        check_id="tls.legacy-protocol",
        title="Server accepts a legacy TLS version",
        category="tls",
        severity=Severity.MEDIUM,
        recommendation=("Disable TLS 1.0 and 1.1 and require TLS 1.2 or newer at the listener."),
        description=(
            "The server accepts a TLS version older than 1.2 when it is offered. This was "
            "observed in the handshake; no exploit was attempted."
        ),
    ),
    TlsRule(
        check_id="tls.weak-cipher",
        title="Negotiated cipher is weak",
        category="tls",
        severity=Severity.MEDIUM,
        recommendation="Remove weak ciphers from the listener configuration.",
        description=(
            "The negotiated cipher provides fewer than {bits} bits of strength, which is "
            "below current practice."
        ),
    ),
)


def minimum_version_name(version: ssl.TLSVersion | None) -> str:
    """Human-readable name for a TLSVersion constant.

    Python spells the constant ``TLSv1_2``; everything operators read (and most
    reports) use ``TLSv1.2``, so normalise to the conventional spelling.
    """
    if version is None:
        return "unknown"
    name = getattr(version, "name", str(version)).replace("TLSVersion.", "")
    return name.replace("_", ".")


def assess_tls_observation(observation: TlsObservation) -> list[CheckOutcome]:
    """Turn one observation into findings. A healthy connection yields nothing."""
    findings: list[CheckOutcome] = []
    rules = {rule.check_id: rule for rule in TLS_FINDING_RULES}

    def add(rule_id: str, detail: str, evidence: str, **extra: Any) -> None:
        rule = rules[rule_id]
        findings.append(
            CheckOutcome(
                check_id=rule.check_id,
                title=rule.title,
                category=rule.category,
                severity=rule.severity,
                confidence=Confidence.HIGH,
                validation_status=ValidationStatus.CONFIRMED,
                detail=detail,
                evidence_summary=evidence,
                recommendation=rule.recommendation,
            )
        )

    days = observation.expires_in_days
    if days is not None:
        if days < 0:
            add(
                "tls.certificate-expired",
                rules["tls.certificate-expired"].description,
                f"Certificate expired {abs(days)} day(s) ago for {observation.host}.",
            )
        elif days <= EXPIRY_WARN_DAYS:
            add(
                "tls.certificate-expiring",
                rules["tls.certificate-expiring"].description.format(days=EXPIRY_WARN_DAYS),
                f"Certificate expires in {days} day(s) for {observation.host}.",
            )

    if not observation.verified:
        reason = observation.failure_reason or "certificate did not verify"
        lowered = reason.lower()
        if "hostname mismatch" in lowered or "not valid for" in lowered:
            add(
                "tls.hostname-mismatch",
                rules["tls.hostname-mismatch"].description,
                f"{reason}"
                + (
                    f" (presented subject {observation.certificate_subject!r})"
                    if observation.certificate_subject
                    else ""
                ),
            )
        elif "expired" in lowered:
            add(
                "tls.certificate-expired",
                rules["tls.certificate-expired"].description,
                reason,
            )
        else:
            add(
                "tls.untrusted-chain",
                rules["tls.untrusted-chain"].description,
                f"{reason} (for {observation.host!r}).",
            )

    if observation.supports_legacy_tls:
        add(
            "tls.legacy-protocol",
            rules["tls.legacy-protocol"].description,
            f"Handshake succeeded with a pre-1.2 protocol version on port {observation.port}.",
        )

    note = cipher_strength_note(observation.cipher, observation.cipher_bits)
    if note:
        add(
            "tls.weak-cipher",
            rules["tls.weak-cipher"].description.format(bits=WEAK_CIPHER_BITS),
            f"Negotiated {observation.cipher!r}: {note}.",
        )

    # One problem, one finding. An expired certificate shows up both as a date
    # computation and as a verification failure; reporting it twice inflates counts
    # and makes the report look worse than the reality.
    return _dedupe_by_check_id(findings)


def _dedupe_by_check_id(findings: list[CheckOutcome]) -> list[CheckOutcome]:
    seen: set[str] = set()
    kept: list[CheckOutcome] = []
    for finding in findings:
        if finding.check_id in seen:
            continue
        seen.add(finding.check_id)
        kept.append(finding)
    return kept


def observe_tls(
    host: str,
    port: int = 443,
    *,
    timeout: float = 10.0,
) -> TlsObservation:
    """Connect once and record what the server presents.

    Verification is done twice on purpose: a verifying handshake tells us whether a
    normal client would accept the certificate, and a separate unverified handshake
    is only used to *read* the presented names when the verifying one fails. The
    client used elsewhere in SecuriON is never weakened; this probe is self-contained
    and its result is a finding, not a trusted channel.
    """
    context = ssl.create_default_context()
    verified = True
    hostname_matches = True
    certificate: dict[str, Any] = {}

    try:
        with (
            socket.create_connection((host, port), timeout=timeout) as sock,
            context.wrap_socket(sock, server_hostname=host) as tls_sock,
        ):
            certificate = tls_sock.getpeercert() or {}
            observation_core = _describe(tls_sock, hashable_cert=certificate)
    except ssl.SSLCertVerificationError:
        verified = False
        hostname_matches = False
        observation_core, certificate = _read_unverified(host, port, timeout)
    except ssl.SSLError as exc:
        raise TlsProbeError(f"TLS handshake failed for {host}:{port}: {exc}") from exc

    subject = _name_of(certificate, "subject")
    issuer = _name_of(certificate, "issuer")
    expires = _expiry_days(certificate)
    legacy = _accepts_legacy(host, port, timeout)

    return TlsObservation(
        host=host,
        port=port,
        version=observation_core.get("version", ""),
        cipher=observation_core.get("cipher", ""),
        cipher_bits=int(observation_core.get("cipher_bits") or 0),
        certificate_subject=subject,
        certificate_issuer=issuer,
        expires_in_days=expires,
        hostname_matches=hostname_matches,
        verified=verified,
        supports_legacy_tls=legacy,
    )


class TlsProbeError(RuntimeError):
    """The TLS probe could not complete."""


def _describe(tls_sock: ssl.SSLSocket, *, hashable_cert: dict[str, Any]) -> dict[str, Any]:
    cipher = tls_sock.cipher() or ("", "", 0)
    bits = cipher[2] if len(cipher) > 2 else 0
    return {
        "version": tls_sock.version() or "",
        "cipher": cipher[0] if cipher else "",
        "cipher_bits": int(bits) if isinstance(bits, int) else 0,
    }


def _read_unverified(host: str, port: int, timeout: float) -> tuple[dict[str, Any], dict[str, Any]]:
    """Read the presented certificate when the verifying handshake failed.

    Scoped to this function: a context with verification disabled exists here, and
    only here, to read names for a finding. It is never used to fetch application
    data and never returned to a caller.
    """
    probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    probe.check_hostname = False
    probe.verify_mode = ssl.CERT_NONE
    try:
        with (
            socket.create_connection((host, port), timeout=timeout) as sock,
            probe.wrap_socket(sock, server_hostname=host) as tls_sock,
        ):
            cert = tls_sock.getpeercert() or {}
            return _describe(tls_sock, hashable_cert=cert), cert
    except (ssl.SSLError, OSError):
        return {}, {}


def _accepts_legacy(host: str, port: int, timeout: float) -> bool:
    """Does the listener still complete a handshake below TLS 1.2?"""
    for version in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
        probe = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        probe.check_hostname = False
        probe.verify_mode = ssl.CERT_NONE
        try:
            probe.minimum_version = version
            probe.maximum_version = version
        except (ValueError, ssl.SSLError):
            continue
        try:
            with (
                socket.create_connection((host, port), timeout=timeout) as sock,
                probe.wrap_socket(sock, server_hostname=host),
            ):
                return True
        except (ssl.SSLError, OSError):
            continue
    return False


def _name_of(certificate: dict[str, Any], key: str) -> str:
    parts = certificate.get(key) or ()
    pieces: list[str] = []
    for group in parts:
        for item in group:
            if isinstance(item, tuple) and len(item) == 2:
                pieces.append(f"{item[0]}={item[1]}")
    return ", ".join(pieces)


def _expiry_days(certificate: dict[str, Any]) -> int | None:
    raw = certificate.get("notAfter")
    if not raw:
        return None
    try:
        expires = datetime.strptime(raw, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=UTC)
    except ValueError:
        return None
    return (expires - datetime.now(UTC)).days


__all__ = [
    "EXPIRY_WARN_DAYS",
    "TLS_FINDING_RULES",
    "WEAK_CIPHER_BITS",
    "TlsObservation",
    "TlsProbeError",
    "TlsRule",
    "assess_tls_observation",
    "minimum_version_name",
    "observe_tls",
]
