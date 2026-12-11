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