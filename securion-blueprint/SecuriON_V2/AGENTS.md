# Instructions for AI coding agents

You are implementing SecuriON from the project specification. Read all documents in `docs/` before coding. These documents define the product; where implementation details are unspecified, record a decision rather than silently inventing behavior.

## Role and working method

1. Implement only the currently approved phase and its acceptance criteria.
2. Work in small, reviewable increments. Do not generate the entire product in one pass.
3. Before changing code, inspect the existing repository and preserve working behavior.
4. Create or update tests with every behavior change.
5. Run formatting, linting, type checks (where configured), unit tests, and relevant integration tests. Report exact commands and results.
6. Never claim a feature works unless it was executed and verified in this environment.
7. If a dependency, emulator, external scanner, or OS-specific facility is unavailable, report it as `NOT_RUN` with the reason. Do not fabricate a successful scan.
8. Keep documentation, CLI help, configuration examples, and tests synchronized with implementation.
9. Prefer small typed interfaces and dependency injection. Avoid giant modules and hidden global state.
10. Add an Architecture Decision Record when a significant design choice changes.

## Security and authorization requirements

- Treat all targets and source repositories as untrusted input.
- Do not perform active network tests unless the user explicitly confirms authorization and a bounded target scope.
- Do not scan arbitrary public IP ranges, adjacent hosts, or discovered third-party domains automatically.
- Resolve and validate scope before network requests; block loopback/private networks only when policy requires it, not by accidental blanket assumptions. Local labs must remain testable.
- Support allowlisted hosts, ports, paths, request budgets, concurrency caps, timeouts, and rate limits.
- Never run destructive tests, denial-of-service tests, brute force, credential stuffing, or data-exfiltration tests.
- Do not exploit findings to obtain persistence, execute arbitrary commands, or access real user data.
- Do not store raw passwords, access tokens, cookies, private keys, or full sensitive request/response bodies in reports.
- Redact secrets and personal data in evidence by default. Store only the minimum evidence required to substantiate a finding.
- Avoid shell=True and unsafe command-string construction. Use argument arrays, timeouts, controlled working directories, and validated executable paths.
- Treat scanner output as untrusted data. Validate schemas and escape output in HTML reports.
- Never upload source code, APKs, reports, or evidence to external services without explicit user opt-in and clear disclosure.
- Do not weaken TLS verification globally. Any test that intentionally evaluates TLS behavior must be isolated and clearly labeled.
- No exploit payload cookbook or automated exploitation functionality is in scope.

## Architecture requirements

- Python package using `src/` layout.
- CLI built with Typer; terminal presentation may use Rich.
- Core orchestrator independent of individual scanner vendors.
- Scanner adapters behind typed interfaces.
- Normalize all findings into the common finding schema in `CLI_AND_DATA_CONTRACTS.md`.
- Keep web, Android, source-code, dependency, and runtime checks as separate capabilities.
- Use SQLite for local scan metadata in the initial release. Evidence files must be stored separately with restrictive permissions.
- Make external tool integrations optional. `securion doctor` must explain missing tools and supported capabilities.
- Tool version, configuration, ruleset version, and scan timestamp must be recorded for reproducibility.
- Do not silently download or execute scanner binaries. Installation and updates must be user-controlled.

## Phase 1 implementation scope

Implement only:
- package skeleton and CLI entry point;
- `--help`, `--version`, and `doctor`;
- configuration loading and validation;
- authorization/scope model and explicit confirmation flow (no scanner actions yet);
- common finding and scan-result models;
- SQLite repository and migrations;
- report serialization for an empty/demo scan only;
- unit tests and documentation.

Do not implement active web/mobile scanners in Phase 1. Do not create placeholder commands that pretend to scan. Commands for later phases may be omitted or clearly return `NotImplemented` with an honest message.

## Definition of done

A task is done only when:
- acceptance criteria are met;
- tests cover normal, invalid, and failure paths;
- no secrets or sensitive fixtures are committed;
- lint/type/test commands pass or exceptions are documented;
- CLI output and exit codes are documented;
- the implementation status is accurately reflected in README and docs;
- no unsupported security claim is made.
