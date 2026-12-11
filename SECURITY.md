# Security policy

## Scope of this policy

This policy covers vulnerabilities **in SecuriON itself** — the CLI, its data
model, its storage, its report renderers, and its policy gate.

It does not cover findings that SecuriON reports about a third-party target. If
SecuriON reports a vulnerability in your application, that belongs to your
application's own disclosure process.

## Reporting a vulnerability in SecuriON

Do not open a public issue. Contact the maintainer privately with:

- the affected version (`securion --version`) and platform;
- a description of the issue and its security impact;
- a minimal reproduction;
- whether the issue has been disclosed elsewhere.

You will get an acknowledgement, an assessment, and a coordinated disclosure
timeline.

## Supported versions

Only the latest released version receives security fixes. SecuriON is
pre-release software; this will become a version table at 1.0.

## Intended use and limits

SecuriON is an assessment aid for systems you own or are explicitly authorized to
test. It is not a guarantee of security, not a substitute for expert review, and
not an exploitation framework.

- Active testing requires an acknowledged authorization record with an expiry, an
  exact target scope, and a bounded request budget.
- SecuriON refuses destructive tests, denial-of-service, brute force, credential
  stuffing, persistence, and data exfiltration, and those categories cannot be
  enabled by configuration.
- Authorization is never inferred from a URL, a repository name, or a hostname.

Running SecuriON against systems you are not authorized to test may be illegal.
That is your responsibility, not the tool's.

## Security properties the implementation maintains

| Property | Where |
|---|---|
| Scope checked before every request; redirects revalidated | `core/scope.py` |
| Requests, concurrency, rate and duration bounded with conservative defaults | `core/scope.py::Limits` |
| Secrets masked in terminal, logs, reports and command metadata | `evidence/redact.py` |
| Sensitive evidence excluded from exports by default | `models/evidence.py` |
| Untrusted scanner text escaped in HTML; no remote resources | `reporting/html.py` |
| Plaintext credentials in config rejected | `core/config.py` |
| No subprocess is spawned in Phase 1 | — (adapters arrive Phase 2+) |

## Handling of your data

- **Local first.** Scans, evidence and reports are written to your data directory.
- **No telemetry.** SecuriON sends nothing anywhere on its own.
- **No automatic upload.** Source code, APKs and evidence are never transmitted to
  an external service. Future advisory lookups will require explicit opt-in and
  will disclose what is sent.
- **Redaction by default.** Authorization headers, cookies, tokens, passwords and
  private keys are masked before they reach any sink.
- **Deletion.** `securion.db`, the evidence directory and the reports directory are
  ordinary files you can remove at any time.
