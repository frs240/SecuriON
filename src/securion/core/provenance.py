"""Assemble a finding's provenance from what the orchestrator knows.

An adapter knows its rule id and its location. The orchestrator knows the engine's
display name and version, the artifact it wrote, the profile and the moment the run
finished — and it is the only place where all of that is in hand at once. Stamping
there means an adapter cannot forget the field, and cannot invent a value for it.

The mapping from capability to method is deliberately conservative. An engine that
reviews configuration statically is not making a dynamic observation, and labelling it
DAST because it talked to a server would overstate what was proven.
"""

from __future__ import annotations

from datetime import datetime

from securion.adapters.base import AdapterCapability
from securion.models import Finding, FindingMethod, Provenance

#: Capability → how the finding was detected. Anything unmapped becomes ``None``
#: rather than a guess.
_CAPABILITY_METHOD: dict[AdapterCapability, FindingMethod] = {
    AdapterCapability.SAST: FindingMethod.SAST,
    AdapterCapability.SECRETS: FindingMethod.SECRET_SCAN,
    AdapterCapability.SCA: FindingMethod.SCA,
    AdapterCapability.ANDROID_MANIFEST: FindingMethod.CONFIGURATION_REVIEW,
    AdapterCapability.WEB_DAST: FindingMethod.DAST,
    AdapterCapability.WEB_PASSIVE: FindingMethod.DAST,
    AdapterCapability.MOBILE_STATIC: FindingMethod.SAST,
    AdapterCapability.MOBILE_RUNTIME: FindingMethod.RUNTIME,
}


def method_for(
    capabilities: frozenset[AdapterCapability], *, active: bool = False
) -> FindingMethod | None:
    """How an adapter detects, from what it declares.

    An adapter claiming two capabilities produces findings of ambiguous method, so
    the answer is ``None`` — better absent than arbitrary.

    ``active`` separates observation from payload-sending. Both web adapters declare
    the same capability, but one only reads responses and the other asks the DAST
    engine to probe: calling the reader DAST would overstate what was proven.
    """
    if len(capabilities) != 1:
        return None
    capability = next(iter(capabilities))
    if capability is AdapterCapability.WEB_PASSIVE:
        # ZAP's passive mode is still the DAST engine, and reports its alerts as
        # observations; a header read by SecuriON is configuration review. The
        # adapter's own name is the tiebreaker the caller supplies via `active`.
        return FindingMethod.DAST if active else FindingMethod.CONFIGURATION_REVIEW
    return _CAPABILITY_METHOD.get(capability)


def stamp(
    findings: list[Finding],
    *,
    engine: str,
    engine_version: str | None,
    capabilities: frozenset[AdapterCapability],
    observed_at: datetime,
    target: str | None,
    profile: str | None,
    artifact: str | None = None,
    active: bool = False,
) -> None:
    """Attach one provenance record to each finding that has none for this engine.

    Findings an adapter already annotated keep their records: an adapter that knows
    more about its own source (a native check with a stable internal id) should not be
    overwritten by the generic stamp. Existing records are never duplicated.
    """
    method = method_for(capabilities, active=active)
    for finding in findings:
        if any(record.source_engine == engine for record in finding.provenance):
            continue
        finding.provenance.append(
            Provenance(
                source_engine=engine,
                source_engine_version=engine_version,
                source_rule_id=finding.source_rule_id,
                source_method=method,
                source_target=target or finding.asset_id,
                scan_profile=profile,
                observed_at=observed_at,
                source_artifact=artifact,
            )
        )


__all__ = ["method_for", "stamp"]
