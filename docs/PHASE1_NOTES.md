# Phase 1 implementation notes

Status: **complete**. This document records what Phase 1 delivers, how it was
verified, and what it deliberately does not do.

## 1. What Phase 1 delivers

| Area | Delivered |
|---|---|
| Package | `src/` layout, `pyproject.toml` (hatchling), `pip install -e .` |
| CLI | Typer app, `--help`, `--version`, exit-code contract in help |
| Interactive | Menu limited to the two assessment choices plus Exit; TTY-only |
| Diagnostics | `securion doctor` (text and `--format json`) |
| Configuration | Pydantic validation, unknown-key rejection, plaintext-secret rejection, env-var indirection |
| Scope | `Scope`, `PolicyGate`, authorization/expiry, host/scheme/port/path, subdomain anchoring, exclusions, redirect revalidation, request budget, profile gating |
| Models | `Scan`, `Finding`, `Evidence`, `ToolRun`, `CodeLocation`, documented enums, deterministic fingerprints |
| Redaction | Value patterns + sensitive field names, applied to text, mappings, command metadata and log records |
| Storage | SQLite, versioned migrations, repositories, fingerprint upsert |
| Reporting | Versioned JSON schema, self-contained escaped HTML, terminal summary |
| Tests | 193 unit and integration tests |
| CI | Windows and Linux, Python 3.11-3.13, lint + format + tests + CLI smoke test + secret grep |

## 2. Commands

```bash
securion --help
securion --version
securion doctor [--format json] [--data-dir PATH]
securion config validate --file ./securion.yaml
securion scope validate  --file ./authorized-scope.yaml
securion scan list [--limit N] [--format json]
securion report show SCAN_ID
securion report export SCAN_ID --format html|json [--out DIR]
securion report demo
```

`report demo` exists solely to exercise persist → render end to end, because
Phase 1 ships no scanner. It records a scan in which **no checks ran** and it
says so in the report body and in the scan's limitations list.

## 3. Verification performed

Run in this environment (Windows 11, Python 3.14.3, venv):

```text
python -m pytest                                -> 193 passed
python -m ruff check .                          -> All checks passed!
python -m ruff format --check .                 -> 53 files already formatted
securion --version                              -> securion 0.1.0
securion doctor                                 -> rc=0, all engines NOT AVAILABLE, no crash
securion config validate --file config/securion.example.yaml          -> valid
securion scope validate  --file config/authorized-scope.example.yaml  -> valid
securion web scan --url http://127.0.0.1:8000   -> rc=3, NOT_IMPLEMENTED
securion report demo -> scan list -> report show -> report export     -> rc=0
```

Terminal output was additionally checked byte-wise for non-ASCII characters,
because the legacy Windows console encodes to cp1252 and turns U+2014 into
mojibake. A regression test enforces this.

## 4. Explicit non-goals in Phase 1

- **No scanner adapter.** ZAP, MobSF, Semgrep, Gitleaks, OSV-Scanner, JADX and
  ADB are detected by `doctor` only. Nothing is executed.
- **No network activity of any kind.** `PolicyGate` is implemented and tested,
  but nothing in the CLI calls it yet because nothing makes requests.
- **No placeholder scanning.** `web/api/code/mobile` commands print
  `NOT_IMPLEMENTED` with the owning phase and exit `3`. They produce no scan
  record and no findings.
- **No PDF, SARIF or scan comparison.** Phase 6.

## 5. Known limitations

1. `report show` and `report export` exit `1` when the scan has findings, so CI
   can gate on them. A scan with zero findings exits `0`. Neither code means the
   target is secure.
2. The interactive menu is exercised through `CliRunner`; a real TTY session was
   verified manually but is not covered by an automated test.
3. `DoctorReport.adapters[].implemented` is hard-coded `false`. Phase 2-4 must
   change it when an adapter lands, otherwise `doctor` would misreport coverage.
4. Python 3.14 is not in the CI matrix (3.11-3.13). It was tested manually here
   because it is this machine's interpreter.
5. Version pinning is a minimum-bound policy (`>=`), not a lock file. A lock file
   should be added before a release (Phase 6).
6. The scope file is validated but not yet hashed into the scan record;
   `scan.scope_id` is recorded as `None` until Phase 3 adds scope persistence.

## 6. Deviations from the blueprint, and why

| Item | Blueprint | Implemented | Reason |
|---|---|---|---|
| Menu size | `CLI_UX_SPEC.md` §2 lists 9 entries; §10 lists 3 | 3 entries | §10 and the project owner's instruction are later and explicit; §2 is superseded |
| Phase 1 reports | JSON only | JSON **and** HTML | Owner requirement; HTML adds no new data source, both render from the same persisted result |
| ADR numbering | Two records numbered ADR-005 | Second renumbered ADR-007 | Duplicate identifier in the source document |
| License | Unspecified | MIT | Owner decision; permissive reuse |

## 7. Next phase

Phase 2 (source-code baseline) per `IMPLEMENTATION_PLAN.md`: a SAST adapter, a
secrets scanner, an SCA adapter, and an adapter registry behind the typed
interface in `ARCHITECTURE.md` section 4. Each adapter must:
declare availability, record version and ruleset hash, report `NOT_RUN` when the
engine is absent, and attach relative file path plus line/column when the engine
supplies them.

## 8. Terminal presentation layer (added after TERMINAL_UI_DESIGN.md)

`securion/terminal.py` implements the terminal UI specification:

- Capability detection: `supports_unicode` (TTY **and** encodable) and
  `supports_color` (`--no-color`, then `NO_COLOR`/`FORCE_COLOR`, then TTY).
- Theme and semantic styles for severity and engine state.
- `status_label`/`status_text`: every state renders as a word plus a colour, so a
  check that never ran can never look like a pass on a monochrome terminal. An
  unmapped state is shown verbatim rather than coerced into a known-good label.
- `banner`: ASCII wordmark, or a one-line header below 60 columns.
- `configure_typer_boxes`: switches Typer's help panel between `ROUNDED` and
  `ASCII`. Rich's `safe_box` is insufficient because it only swaps one Unicode
  border set for another, and Typer does not expose the panel box, so the panel
  constructor is wrapped.
- `table_box`: `ROUNDED` on a Unicode-capable TTY, `ASCII` otherwise.

Global options: `--no-color`, `--quiet`, `--verbose`, `--no-banner`. They are
resolved once in the root callback into a session object, so command bodies stay
flat. JSON output and redirected stdout never receive a banner or escape codes.

Progress animation is intentionally **not** implemented: Phase 1 spawns no engine,
so there is no real work to animate. `TERMINAL_UI_DESIGN.md` section 6.1 forbids
displaying a spinner without real work behind it. Spinners, progress bars and the
multi-engine status display land with the orchestrator in Phase 2/3.

### Verification for this layer

```text
python -m pytest                                 -> 265 passed
securion --help                                  -> 0 non-ASCII bytes when piped
securion --no-color doctor                       -> 0 escape sequences
securion doctor (Windows console, cp1252)        -> ASCII borders, no mojibake
```

### Added limitation

`FORCE_COLOR=1` on a stream that is not a TTY makes Rich emit colour through the
Win32 console API rather than ANSI escapes, so a piped `cat -v` shows no escape
codes. Colour is applied correctly on a real terminal; the redirected case cannot
be asserted byte-wise on Windows. The test suite therefore asserts the
*absence* of escapes in `--no-color` mode, which is the property that matters for
logs and CI.
