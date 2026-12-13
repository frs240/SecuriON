# Architecture Decision Records — SecuriON implementation

These records cover decisions made while implementing SecuriON. The blueprint's
own ADRs live in [`securion-blueprint/docs/ADR.md`](../securion-blueprint/SecuriON_V2/docs/ADR.md).

## ADR-007: Two-choice interactive menu, unified engine and report model

Status: **Accepted** (Phase 1).

**Context.** The blueprint contains two conflicting menu specifications:
`CLI_UX_SPEC.md` section 2 lists nine top-level entries; section 10 lists three.
The project owner also requires exactly two assessment choices.

**Decision.** The interactive menu shows only `[1] Web Application Pentest`,
`[2] Mobile Application Pentest`, `[0] Exit`. API and source-code capabilities
are nested inside the relevant workflow. Direct subcommands remain available for
automation. The higher-numbered, later section and the owner's instruction win.

**Consequences.** Section 2 of the UX spec is superseded. Menu entries carry the
phase that will implement them, and say so instead of pretending to scan.
The blueprint's duplicate `ADR-005` identifiers are renumbered: this record is
ADR-007.

## ADR-008: MIT license

Status: **Accepted**.

**Decision.** SecuriON is MIT-licensed.

**Context.** The owner asked for a license others can freely use. MIT allows use,
modification, distribution and sublicensing with attribution and no warranty.

**Consequences.** Third-party tools remain under their own licenses. SecuriON
does not bundle them; `doctor` only detects them.

## ADR-009: `StrEnum` for wire-level status enums

Status: **Accepted**.

**Decision.** All persisted/reported enums derive from `enum.StrEnum`, not
`(str, Enum)`.

**Context.** Values cross a JSON boundary and a SQLite column. `StrEnum` gives
`str` semantics, `json.dumps` support, and a `str()` that returns the value
rather than `"Severity.HIGH"`. Available from Python 3.11, which matches the
floor set in `pyproject.toml`.

## ADR-010: Fingerprint identity excludes evidence, timestamps and severity

Status: **Accepted**.

**Decision.** A finding's deduplication key is a truncated SHA-256 over
`(version, source_adapter, source_rule_id, category, sub_category, asset_id,
location, file_path, start_line, start_column)`.

**Context.** Re-running a scanner must update a finding, not duplicate it. If
severity or evidence were included, a rescored or re-evidenced finding would fork
into a second identity.

**Consequences.** Storage upserts on `(scan_id, fingerprint)` and keeps the
original `finding_id` and `first_seen`, refreshing only the current fields.
`FINGERPRINT_VERSION` is bumped if the recipe changes, so old and new IDs never
collide silently.

## ADR-011: Report export is a pure render over persisted state

Status: **Accepted**.

**Decision.** `report export` and `report show` both load the stored scan and
render. Neither invokes an adapter, resolves a target or opens a socket.

**Context.** The blueprint requires terminal/report parity: identical data, and
an export must never launch a second scan.

**Consequences.** Reproducibility is testable (byte-identical exports), and an
export done a month later reports exactly what the scan recorded, including
engine failures and `NOT_RUN` states.

## ADR-012: Terminal output is ASCII unless the terminal can render Unicode

Status: **Accepted**. Amended after `TERMINAL_UI_DESIGN.md` was added.

**Decision.** Glyph choice is a runtime capability check, not a fixed style.
Unicode box/spinner glyphs are used only when the stream **is a TTY** and its
encoding can represent them. Otherwise ASCII: `+--+` borders, `[....]` progress.
Bar/chart and table borders follow the same switch. Text written to a redirected
stream or a pipe is always plain ASCII.

**Context.** The design document asks for Unicode spinners and progress bars with
an ASCII fallback. On Windows, Rich's legacy console renderer encodes via cp1252,
where U+2014 becomes byte `0x97` and U+2500-family box glyphs cannot be encoded at
all — both were observed during Phase 1 verification. The condition is therefore
`isatty() AND encoding-can-represent`, because a cp1252 console is a TTY that
still cannot render the glyphs.

**Consequences.** `securion.terminal.supports_unicode` and `table_box` drive the
choice; `configure_typer_boxes` switches Typer's help panel between `ROUNDED` and
`ASCII`. A regression test asserts ASCII-only output when stdout is not a TTY.
Rich's `safe_box` alone is insufficient — it only swaps one Unicode set for
another — so the panel constructor is wrapped.

## ADR-014: Presentation is a separate layer from scanning

Status: **Accepted**.

**Decision.** `securion/terminal.py` owns theme, capability detection, status
labels and the banner. Services receive a `Console` and structured records; they
never decide whether a scan succeeded. Status is rendered through
`status_text(state)`, which maps an engine state to a **label plus** a colour, so
"NOT RUN" and "DONE" cannot be confused on a monochrome terminal.

**Context.** `TERMINAL_UI_DESIGN.md` section 11 requires presentation to be
separate from engines, and section 10 forbids colour as the only signal.

**Consequences.** An unmapped state renders verbatim (upper-cased) rather than
being coerced into a known-good label, so a new engine state shows up honestly
instead of looking like a pass. `--no-color`, `--quiet` and `--no-banner` are
global options resolved once into a `Session` object.

## ADR-013: Non-TTY invocation prints help instead of prompting

Status: **Accepted**.

**Decision.** With no arguments and no attached TTY, SecuriON prints help and
exits `0`. The interactive menu runs only on a real TTY.

**Context.** CLI_UX_SPEC section 11 requires no interactive prompt in CI. A
prompt on stdin reads EOF or hangs the pipeline.

**Consequences.** `securion | grep ...` cannot block. Scripts that want the menu
must allocate a TTY.
## ADR-015: Semgrep as the primary SAST engine

Status: **Accepted**.

**Decision.** Semgrep OSS is the SAST adapter, and SecuriON vendors its own rule
pack in `src/securion/rules/python/security.yaml` rather than fetching a registry pack.

**Context.** `IMPLEMENTATION_PLAN.md` lists Semgrep and CodeQL as candidates and
requires the choice be recorded before integration. Evaluated against the stated
criteria: Semgrep emits stable JSON with file, line and column per match (verified
at 1.189.0); it installs from PyPI on Windows and Linux; it runs fully offline; and
its licence places no restriction on this use. CodeQL carries licensing and
workflow constraints the plan explicitly warns about.

**Consequences.** Scans never depend on the network for rules, and
`SemgrepAdapter.ruleset_version()` records a hash of the pack, so a scan states
exactly which rules produced it. The rule pack is now a maintained asset: adding a
rule is a code change with tests, not a config tweak. Semgrep's per-process startup
costs seconds, so availability is cached per adapter instance.

## ADR-016: Secret scanning is built in, not delegated to Gitleaks

Status: **Accepted**.

**Decision.** Secret detection is a SecuriON-owned pattern scanner
(`adapters/secrets.py`), not a wrapped Gitleaks binary.

**Context.** `IMPLEMENTATION_PLAN.md` lists Gitleaks as a candidate. Two facts
changed the trade-off. First, redaction (`evidence/redact.py`) already needs the
same provider-token patterns, so a second implementation would be duplicated
maintenance. Second, the property that matters most for this finding class is that
the matched value never reaches output, and only code built for that guarantee can
enforce it: the adapter records the location and credential type, marks evidence
sensitive and non-exportable, and writes no raw artifact at all.

**Consequences.** The scanner finds recognised token formats, private-key blocks
and literal credential assignments, with placeholder and environment-indirection
suppression to limit false positives. It is weaker than an entropy-based scanner on
unusual secret formats; that weakness is documented in `docs/PHASE2_NOTES.md`
rather than hidden.

## ADR-017: Advisory lookups require explicit, informed consent

Status: **Accepted**.

**Decision.** The `pip-audit` adapter performs no work unless the caller passes
`--allow-advisory-network`. Its descriptor declares `requires_network=True`, and
the refusal message names the advisory service and states exactly what would be
sent.

**Context.** `PRD.md` non-goals and ADR-004 require local-first behaviour and
explicit opt-in for external services. A dependency audit cannot be performed
offline without a local advisory database. Separately, `NETWORK_CAPABILITIES` in
`adapters/base.py` deliberately omits SCA, because reaching a public advisory
database is a different axis from reaching the assessment target, and conflating
them would make the scope gate's meaning ambiguous.

**Consequences.** The default run of `securion code scan` sends nothing anywhere.
Dependency findings require a deliberate flag, and the report records the check as
`NOT_RUN` with the consent reason when the flag is absent. `--fix` is never passed,
so SecuriON never modifies a user's dependencies.

## ADR-018: The orchestrator derives scan status from what actually ran

Status: **Accepted**.

**Decision.** `Scan.status` is computed from the recorded `ToolRun` statuses: all
`NOT_RUN` → `failed`; any `ERROR`/`TIMEOUT`/`PARTIAL`/`NOT_RUN` → `partial`;
cancelled → `cancelled`; otherwise `completed`.

**Context.** `ARCHITECTURE.md` section 8 requires one execution state per test and
forbids presenting a failed scanner as a clean result. A scan where nothing ran is
the dangerous case: it has zero findings, so a naive implementation would report
success.

**Consequences.** A scan in which every adapter was unavailable exits `4` with
status `failed` and an explicit limitation line, never `0`. A scan that genuinely
ran and found nothing stays `completed` with exit `0`; the report carries the
disclaimer that this does not prove the target is secure.

## ADR-019: The HTTP client cannot exist without a policy gate

Status: **Accepted**.

**Decision.** `HttpClient.__init__` requires a `PolicyGate`. There is no constructor
that produces a client without one, and urllib's own redirect follower is replaced.

**Context.** `ARCHITECTURE.md` section 4 requires every network adapter to receive a
scope-limited client rather than a raw HTTP client. Enforcing that by convention would
mean one careless adapter silently bypassing the boundary. Redirects are the specific
hole: urllib follows them internally, which would step outside the gate.

**Consequences.** A web check cannot reach an unauthorized host even if it tries.
Every hop is revalidated, and a redirect to a metadata address such as
`169.254.169.254` is recorded and refused rather than followed. Budget is charged in
exactly one place (`check_url`), because charging on both the request and the redirect
check halved the effective budget — a bug this phase found and fixed.

## ADR-020: TLS verification is never disabled for client traffic

Status: **Accepted**.

**Decision.** `build_client_ssl_context()` verifies certificates, checks hostnames and
requires TLS 1.2 or newer. It is the only context built for outbound traffic. The TLS
*probe* uses a separate, function-scoped non-verifying context whose only job is to read
the certificate a verifying client would reject.

**Context.** `AGENTS.md` forbids weakening TLS verification globally, and
`SECURITY_TEST_MATRIX.md` requires TLS assessment. These pull in opposite directions:
you cannot inspect a bad certificate by verifying it.

**Consequences.** Assessment and assessment *of* TLS are separated. A finding states
`verified=False` and quotes OpenSSL's own reason; it never claims the tool accepted a
certificate. The one non-verifying context lives in `_read_unverified`, is never used
to fetch application data, and is called out in `docs/PHASE3_NOTES.md` section 5 as the
place to look during a security audit of SecuriON itself.

## ADR-021: Passive checks verify by default; active tests need authorization

Status: **Accepted**.

**Decision.** `passive` is the default profile and can be run with an acknowledged
scope. `standard` requires `--confirm-authorized` in addition. Neither bypasses the
scope gate.

**Context.** `CLI_AND_DATA_CONTRACTS.md` requires explicit authorization for active
tests, and `PROFILE` definitions in `ARCHITECTURE.md` describe `standard` as bounded
active checks. Phase 3 delivers only observation, so `standard` currently adds the
authorization requirement without adding checks.

**Consequences.** The authorization path is exercised and tested before there is
anything dangerous to run behind it, which is the safer order. The gap — `standard`
does not yet run active tests — is stated in `docs/PHASE3_NOTES.md` section 5 rather
than papered over by relabelling passive checks as active.

## ADR-022: ZAP is integrated as a passive, opt-in adapter

Status: **Accepted**. Superseded in part by PO: the adapter now exists and is verified.

**Decision.** `securion.adapters.zap` runs a **passive** scan through a running ZAP
daemon, selected with `--adapters zap` and pointed at the daemon with `--zap-url`.
The active scanner is never enabled by this adapter.

**Context.** An earlier decision deferred ZAP because it could not be verified here.
ZAP 2.17.1 was then downloaded and run on Java 21, which made end-to-end verification
possible — and it immediately exposed four defects a written-from-memory adapter would
have shipped: `setContextInScope` needs `booleanInScope`, context creation is not
idempotent, passive scanning is asynchronous, and `risk` arrives as a word with
`riskcode` empty.

**Consequences.** ZAP findings are real alerts from a real engine, normalized into the
same model as every other adapter. The active scanner stays off: it sends payloads and
changes server state, and enabling it belongs to Phase 3's bounded active-testing work,
not to a passive adapter. ZAP's own traffic cannot be intercepted by SecuriON's client,
so scope is enforced by checking the seed URL first and by loading a ZAP context that
keeps the crawl on-site — that limit is stated in `docs/PHASE3_NOTES.md`.

## ADR-023: Android manifest analysis is built in, not delegated to MobSF

Status: **Accepted**.

**Decision.** `securion-android-manifest` parses the compiled binary
`AndroidManifest.xml` itself and applies SecuriON's own checks. MobSF is a separate
adapter (`securion.adapters.mobsf`), reached by `mobile scan --mobsf`, and is off by
default.

**Context.** A built-in reader has real advantages: no Java, no server, no network,
and it works on Windows and in CI. Android's binary XML is a published format, and it
is parsed without executing anything from the archive. MobSF adds a second, independent
opinion and coverage this adapter does not have, so it is worth having — but only as an
optional engine the operator switches on, since it requires a server.

**Consequences.** The manifest surface is covered with no external dependency and is
verified against `aapt2` as independent ground truth. MobSF is an opt-in addition: its
absence is a recorded `NOT RUN`, and the built-in findings survive it. Deep APK
inspection (DEX string tables, compiled resources, native libraries) still needs
MobSF, and that is stated in `docs/PHASE4_NOTES.md` rather than implied away.

## ADR-026: An APK is only uploaded to a loopback MobSF unless consented

Status: **Accepted**.

**Decision.** The MobSF adapter sends the APK to a loopback address by default. Sending
it anywhere else requires `--allow-remote-mobsf`, and a refusal is a recorded `NOT RUN`
with the host named.

**Context.** An APK is the customer's own code, sometimes decompilable to source. ADR-004
establishes local-first behaviour and requires explicit opt-in before an artifact leaves
the machine. A MobSF server on another host is exactly that case, and it is a plausible
setup in a team, so the tool must support it without making it the default.

**Consequences.** The default path never sends a byte off the machine. The consent flag
is validated: passing it without `--mobsf` is rejected as a mistake rather than ignored,
because a safety flag that does nothing is worse than no flag.

## ADR-024: Findings are read as blocks in the terminal, not in a table

Status: **Accepted**.

**Decision.** The terminal summary renders one block per finding (index, severity,
title; then location and rule on their own lines) instead of a four-column table.

**Context.** On an 80-column terminal, `overflow="fold"` split
`AndroidManifest.xml:20` across two lines as `AndroidManifest.xml:2` and `0`. The
location is precisely the value a reader copies out of the terminal, and a table that
mangles it is worse than no table. This affected every adapter, not only Android —
it was simply invisible while paths were short.

**Consequences.** Output is taller but never folded mid-value, at any terminal width.
Counts stay in the tables above, where the values are short.

## ADR-025: An artifact's directory is named after the adapter that wrote it

Status: **Accepted**.

**Decision.** When relocating raw engine output into the report directory, the
sub-directory name comes from the recorded `ToolRun`, not from the file's parent
directory on disk.

**Context.** Adapters write into a staging directory. Some write
`<staging>/<adapter>/file`, others straight into `<staging>/file`. Deriving the name
from the file's parent produced `raw/__pending_raw__/` for the second kind.

**Consequences.** A recorded artifact path is always `raw/<adapter>/<file>`, so a
report reader can find engine output by name. A regression test covers the
top-level-artifact case, and the same phase fixed two related drops: an adapter's
`raw_artifacts` not being copied into the orchestration result, and an adapter that
returns its artifacts while the caller discards them.

## ADR-027: Evaluation metrics with a zero denominator report as undefined

Status: **Accepted**.

**Decision.** The evaluation harness returns `None` for precision, recall, F1 or
false-positive rate whenever the denominator is zero, and renders it as `undefined`.
It never substitutes 0% or 100%.

**Context.** `QUALITY_AND_EVALUATION.md` section 3 requires this explicitly. The
temptation is real: a category with no vulnerable case scoring 0% recall looks like a
failure, 100% looks like success, and both are inventions. The same applies to a
corpus with no negative case, where a false-positive rate of 0% would claim a
precision nobody measured.

**Consequences.** A reader can tell "the tool missed everything here" from "nothing
here was testable", which a zero cannot express. Every report carries the corpus
limitation alongside the numbers, so a perfect score is never presented without the
statement that it describes twelve hand-written fixtures and nothing else.

## ADR-028: Scan comparison keys on the fingerprint, and refuses an unfinished baseline

Status: **Accepted**.

**Decision.** `report compare` matches findings by fingerprint — the same SHA-256
identity used for deduplication — and rejects a baseline whose status is not
`completed` or `partial`.

**Context.** A looser key such as rule id would let a finding that moved lines match
itself, which reads as "still there, unchanged" when the code did change. The
fingerprint includes the file and line, so a moved finding is honestly reported as one
resolved and one new. That is blunt, so every comparison prints the caveat rather than
leaving the reader to infer it.

The unfinished-baseline rule matters more: a failed or cancelled scan has unknown
coverage, so its absent findings would be reported as fixed. A baseline is refused
with exit 2 and an explanation instead.

**Consequences.** The delta can gate a pipeline (exit 1 when something is new), and
"resolved" means the fingerprint is gone rather than the rule stopped firing. Engines
that did not run are named in the limitations for the same reason the baseline rule
exists.
