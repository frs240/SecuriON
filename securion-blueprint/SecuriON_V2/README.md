# SecuriON

**Unified Web & Android Application Security Assessment CLI**

> Working project name. Trademark, package-name, domain, and repository-name availability have not been established.

SecuriON is a planned Python-based, cross-platform CLI that coordinates defensive security assessment of authorized web applications, APIs, Android applications, and their source code. It combines external scanners with SecuriON-owned checks, evidence normalization, validation, risk analysis, and reporting.

## Project status

**Phase 1: specification and foundation planning.** This repository blueprint is a set of product and engineering documents. It is not a working scanner implementation.

## Core principles

- Authorization and explicit scope before active testing.
- Evidence before conclusions; distinguish confirmed, potential, informational, and inconclusive findings.
- Separate severity from confidence.
- Static analysis, dynamic testing, dependency analysis, and business-logic testing are distinct capabilities.
- Do not claim exhaustive coverage or prove that an application is secure.
- Safe defaults, bounded requests, rate limits, secret redaction, and reproducible results.
- Integrate mature tools where appropriate; build SecuriON-specific orchestration, normalization, validation, and selected checks.

## Intended platform support

- CLI host: Windows and Linux first; macOS may be supported where dependencies permit.
- Web: URL-based assessment and source-code assessment.
- Android: APK/AAB (where tooling supports it), Android source tree, emulator/device-assisted testing.
- Android dynamic testing generally requires Android SDK Platform Tools/ADB, an emulator or authorized device, and compatible host configuration. Some workflows may require Linux or a controlled VM/container.
- iOS is out of scope for the initial release.

## Documentation

- [Product Requirements Document](docs/PRD.md)
- [Architecture and Design](docs/ARCHITECTURE.md)
- [Security Testing Matrix](docs/SECURITY_TEST_MATRIX.md)
- [CLI and Data Contracts](docs/CLI_AND_DATA_CONTRACTS.md)
- [CLI UX Specification](docs/CLI_UX_SPEC.md)
- [Implementation Plan](docs/IMPLEMENTATION_PLAN.md)
- [Quality, Verification and Evaluation](docs/QUALITY_AND_EVALUATION.md)
- [Threat Model and Safety](docs/THREAT_MODEL_AND_SAFETY.md)
- [AI Agent Implementation Instructions](AGENTS.md)
- [Architecture Decision Records](docs/ADR.md)

## Intended first-run experience (target design, not implemented yet)

```bash
python -m pip install securion-cli
securion doctor
securion web scan --url http://127.0.0.1:8000 --profile passive
securion code scan --path ./my-project --profile standard
securion mobile scan --apk ./app-debug.apk --profile static
securion report show <scan-id>
securion report export <scan-id> --format html
```

The package name and executable name are provisional. Before publishing, check PyPI, GitHub, domains, and trademarks, then reserve the chosen identifiers.

## Safety

Only scan systems you own or are explicitly authorized to assess. Active testing can change data, trigger account lockouts, send messages, or disrupt services. SecuriON must require explicit authorization and scope for active tests, default to safe/passive checks, and provide an emergency stop.

- `docs/TERMINAL_UI_DESIGN.md` — terminal visual design, loading animations, progress, and output states.


## V2 post-V1 enhancement package

V2 is intended to be applied after V1 is completed and audited:
- [V2 complete test coverage and engine integration](docs/V2_TEST_COVERAGE_AND_ENGINE_INTEGRATION.md)
- [V2 master prompt for the AI coding agent](V2_MASTER_PROMPT_ID.md)
- [V2 changelog](V2_CHANGELOG.md)

V2 expands the Web and Android coverage matrix and defines provenance requirements for every finding. It does not claim that these capabilities are already implemented.


## V2.1 — GitHub distribution and Engine Manager

Read `docs/V2_GITHUB_DISTRIBUTION_AND_ENGINE_MANAGER.md` for the requirements covering installation from GitHub, `securion doctor`, `securion setup`, engine detection/reuse, consent-based engine installation, and Windows/Linux support.

Use `V2_1_MASTER_PROMPT_ID.md` with the coding agent after supplying the V1/V2 repository documentation. The agent must audit the actual V1 implementation before changing code.

**Important:** this is a documentation update, not implementation. Installing SecuriON from GitHub does not automatically install the six external engines.
