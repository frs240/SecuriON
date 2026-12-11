# Architecture Decision Records — SecuriON implementation

These records cover decisions made while implementing SecuriON. The blueprint's
own ADRs live in [`securion-blueprint/docs/ADR.md`](../securion-blueprint/docs/ADR.md).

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

## ADR-012: Terminal output is ASCII-only

Status: **Accepted**.

**Decision.** Text written to the terminal uses ASCII punctuation. Non-ASCII is
permitted in HTML reports, where the charset is declared as UTF-8.

**Context.** On Windows, Rich's legacy console renderer encodes via cp1252, where
U+2014 (em dash) becomes byte `0x97` and displays as mojibake. This was observed
during Phase 1 verification.

**Consequences.** Slightly plainer terminal prose, a regression test that asserts
ASCII-only help/version/doctor/menu output, and no reliance on the user's code
page.

## ADR-013: Non-TTY invocation prints help instead of prompting

Status: **Accepted**.

**Decision.** With no arguments and no attached TTY, SecuriON prints help and
exits `0`. The interactive menu runs only on a real TTY.

**Context.** CLI_UX_SPEC section 11 requires no interactive prompt in CI. A
prompt on stdin reads EOF or hangs the pipeline.

**Consequences.** `securion | grep ...` cannot block. Scripts that want the menu
must allocate a TTY.