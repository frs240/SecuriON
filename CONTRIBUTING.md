# Contributing to SecuriON

## Before you start

Read [`AGENTS.md`](securion-blueprint/SecuriON_V2/AGENTS.md) and the documents in
[`securion-blueprint/docs/`](securion-blueprint/SecuriON_V2/docs/). Where the blueprint and the
implementation disagree, the blueprint is the specification and the disagreement
is a bug in one of them — record the resolution in
[`docs/ADR_IMPLEMENTATION.md`](docs/ADR_IMPLEMENTATION.md) rather than silently
picking one.

## Development setup

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows
source .venv/bin/activate       # Linux

python -m pip install -e ".[dev]"
```

Requires Python 3.11 or newer.

## Before every commit

```bash
python -m ruff format .
python -m ruff check .
python -m pytest
```

All three must pass. Do not commit with a red suite and call it a known issue.

## Rules that are not negotiable

These come from the project's safety requirements and are enforced by tests and
review:

1. **Never fabricate a result.** A scanner that did not run is `NOT_RUN`, never
   `PASS`. If an engine is absent, say so. If you cannot verify something in this
   environment, report it as unverified.
2. **Never invent source locations.** If an engine does not supply a line or
   column, the value stays absent and the output says "Location unavailable".
3. **No destructive or high-volume testing.** No denial of service, brute force,
   credential stuffing, persistence, or data exfiltration — not even behind a
   flag.
4. **Scope is checked before the request, not after.** Redirects and discovered
   links are revalidated. Never infer authorization from a URL or a repository name.
5. **Secrets are redacted everywhere** — terminal, logs, reports, and command
   metadata. Do not commit real credentials, tokens, or private keys, including in
   fixtures. Use obvious fakes such as `ghp_` + repeated characters.
6. **No new runtime dependency unless a few lines cannot do it.** Adding one
   requires an ADR naming the licence and the maintenance outlook.
7. **Escape untrusted content in reports.** Scanner output is untrusted input.
   Reports must not load remote scripts or fonts.

## Adding a scanner adapter

Adapters land in `src/securion/adapters/<engine>/` and must declare:

- a stable adapter ID and version;
- supported target types;
- required optional dependencies;
- whether they perform network activity, and whether they are active or passive;
- supported test categories;
- an execution timeout;
- a result parser that normalizes to the common finding model.

Also required:

- availability detection that reports honestly when the engine is missing;
- recording of engine version, ruleset version/hash, exit code, and a reference
  to the raw output artifact;
- a `ToolRun` record for every execution, including failures;
- unit tests over recorded fixture output, plus a contract test with the engine
  stubbed when it cannot run in CI;
- an entry in `securion.services.doctor.PLANNED_ADAPTERS`, with `implemented`
  switched to `true`.

## Documentation

Keep these synchronized with behaviour in the same change:

- `README.md` — commands, status, limitations;
- `CHANGELOG.md` — under `## [Unreleased]`;
- `docs/PHASE1_NOTES.md` or the notes for the current phase;
- `--help` text when a command, option, or exit code changes.

## Licensing of third-party tools

SecuriON does not bundle third-party executables and does not download them.
`doctor` detects what the user installed. Before integrating a new engine,
record its licence and any redistribution constraints in the ADR.

## Reporting a security issue in SecuriON itself

Do not open a public issue. Contact the maintainer privately with a description,
a reproduction, and the affected version.
