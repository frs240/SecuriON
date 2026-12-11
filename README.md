# SecuriON

**Unified Web & Android Application Security Assessment CLI**

SecuriON is a cross-platform Python CLI that coordinates *authorized* security assessment of
web applications, APIs, Android applications, and their source code: external scanners plus
SecuriON-owned checks, with consistent scope management, a normalized finding model, evidence
handling, validation state, and HTML/JSON reporting.

> **Status: Phase 1 — foundation only.** This release implements the package skeleton, CLI,
> `doctor`, configuration and scope validation, the common data model, SQLite persistence, and
> report rendering. **No scanner adapters are implemented yet.** Commands that would perform an
> assessment exit with `NOT_IMPLEMENTED` and code `3`; they do not simulate a scan.

## Install

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux / macOS
source .venv/bin/activate

python -m pip install -e ".[dev]"
```

Requires Python 3.11 or newer.

## Quickstart

```bash
securion --version
securion doctor
securion config validate --file ./securion.yaml
securion                       # interactive menu (TTY only)
```

## Commands available in Phase 1 

| Command | Purpose |
|---|---|
| `securion --help` | Full help and exit-code contract |
| `securion --version` | Version |
| `securion doctor` | Python, OS, package, config, database and adapter availability |
| `securion config validate --file PATH` | Validate a config file |
| `securion scope validate --file PATH` | Validate a scope/authorization file |
| `securion scan list` | List persisted scans |
| `securion report show SCAN_ID` | Terminal summary from stored results |
| `securion report export SCAN_ID --format html\|json` | Export from stored results |
| `securion report demo` | Persist an empty demo scan and export it |

Report export never launches a second scan: terminal output and exported reports are both
rendered from the same persisted result.

## Interactive menu

The interactive home screen has exactly three choices:

```
[1] Web Application Pentest
[2] Mobile Application Pentest
[0] Exit
```

API, source-code, dependency and secrets capabilities live *inside* those two workflows, not as
separate menu entries. Both entries currently report `NOT IMPLEMENTED` with the phase that will
deliver them. The menu is shown only on a TTY; otherwise `--help` is printed.

## Global options

| Option | Effect |
|---|---|
| `--no-color` | Disable colour and Unicode glyphs; plain ASCII output |
| `--quiet`, `-q` | Suppress the wordmark and decorative output |
| `--verbose`, `-v` | Verbose logging |
| `--no-banner` | Suppress the wordmark only |
| `--version`, `-V` | Print the version and exit |

Placement matters: global options go **before** the subcommand
(`securion --no-color doctor`, not `securion doctor --no-color`). `NO_COLOR` and
`FORCE_COLOR` are honoured. Redirected or piped output is always plain ASCII with
no escape sequences and no banner, so JSON stays machine-readable.

Status is always rendered as a word (`DONE`, `NOT RUN`, `ERROR`, `PARTIAL`)
alongside any colour, so a check that never ran can never be mistaken for a pass
on a monochrome terminal. Progress animation is not implemented yet: Phase 1 runs
no engine, and the design forbids animating work that is not happening.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Completed; no confirmed findings (does not mean secure) |
| 1 | One or more findings |
| 2 | Invalid arguments, configuration, or scope |
| 3 | Required dependency missing, unsupported environment, or not implemented |
| 4 | Scanner execution error or incomplete run |
| 5 | Interrupted / cancelled |
| 6 | Internal error |

## Safety

Only scan systems you own or are explicitly authorized to assess. SecuriON requires explicit
authorization and a bounded scope before any active test, defaults to safe/passive behaviour,
and never runs destructive, denial-of-service, brute-force, or data-exfiltration tests. Evidence
is redacted by default and sensitive evidence is excluded from exports.

A clean scan does not prove an application is secure. See
[`securion-blueprint/docs/THREAT_MODEL_AND_SAFETY.md`](securion-blueprint/docs/THREAT_MODEL_AND_SAFETY.md).

## Documentation

The product specification lives in [`securion-blueprint/`](securion-blueprint/):

- [`docs/PRD.md`](securion-blueprint/docs/PRD.md)
- [`docs/ARCHITECTURE.md`](securion-blueprint/docs/ARCHITECTURE.md)
- [`docs/SECURITY_TEST_MATRIX.md`](securion-blueprint/docs/SECURITY_TEST_MATRIX.md)
- [`docs/CLI_AND_DATA_CONTRACTS.md`](securion-blueprint/docs/CLI_AND_DATA_CONTRACTS.md)
- [`docs/CLI_UX_SPEC.md`](securion-blueprint/docs/CLI_UX_SPEC.md)
- [`docs/IMPLEMENTATION_PLAN.md`](securion-blueprint/docs/IMPLEMENTATION_PLAN.md)
- [`docs/QUALITY_AND_EVALUATION.md`](securion-blueprint/docs/QUALITY_AND_EVALUATION.md)
- [`docs/THREAT_MODEL_AND_SAFETY.md`](securion-blueprint/docs/THREAT_MODEL_AND_SAFETY.md)
- [`docs/ADR.md`](securion-blueprint/docs/ADR.md)
- [`docs/REFERENCES.md`](securion-blueprint/docs/REFERENCES.md)

Implementation notes for Phase 1: [`docs/PHASE1_NOTES.md`](docs/PHASE1_NOTES.md).

## Development

```bash
python -m pytest          # unit tests
python -m ruff check .    # lint
python -m ruff format .   # format
```

## License

MIT — see [LICENSE](LICENSE).
