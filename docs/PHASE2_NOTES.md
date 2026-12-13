# Phase 2 implementation notes

Status: **complete**. This document records what Phase 2 delivers, what was
verified with real engines, and what remains out of scope.

## 1. What Phase 2 delivers

| Area | Delivered |
|---|---|
| Adapter contract | `Adapter` ABC, `AdapterDescriptor`, `AdapterCapability`, `Availability`, `AdapterResult` |
| Registry | `AdapterRegistry` with lazy loading, target-type and capability lookup, availability report |
| Subprocess safety | `SafeRunner`: argument lists, `shell=False`, timeouts, closed stdin, minimal environment, venv-aware executable resolution |
| Traversal safety | `adapters/traversal.py`: size/file limits, binary sniffing, symlinks not followed, ignored-directory pruning |
| SAST | `semgrep` adapter + SecuriON rule pack (`src/securion/rules/python/security.yaml`, 9 rules) |
| Secrets | `securion-secrets` adapter: built-in pattern scanner, 8 rules |
| SCA | `pip-audit` adapter behind an explicit consent gate |
| Orchestrator | `core/orchestrator.py`: planning, bounded execution, one `ToolRun` per adapter, partial-result preservation |
| CLI | `securion code scan` with `--path`, `--profile`, `--checks`, `--adapters`, `--allow-advisory-network`, `--format` |
| Reports | Scan persisted, HTML/JSON/metadata exported per scan, raw engine output under `raw/<adapter>/` |

## 2. Engines actually used

| Adapter | Engine | Version tested | Install |
|---|---|---|---|
| `semgrep` | Semgrep OSS | 1.189.0 | `pip install semgrep` |
| `securion-secrets` | built-in | 1.0.0 | none |
| `pip-audit` | pip-audit | 2.10.1 | `pip install pip-audit` |

Gitleaks was **not** adopted (ADR-016). The detection logic the blueprint asks for
is already needed by redaction, adding a second process would mean a second thing
to install and version, and a built-in scanner can guarantee that the matched
value never reaches a finding, an artifact, or a log.

## 3. Verification performed in this environment

All commands below were run here (Windows 11, Python 3.14.3, venv).

```text
python -m pytest                                 -> 484 passed, 1 skipped
python -m ruff check .                           -> All checks passed!
python -m ruff format --check .                  -> 77 files already formatted
```

End-to-end, with the real engines:

```text
securion code scan --path <project> --checks sast,secrets
  semgrep 1.189.0          DONE
  securion-secrets 1.0.0   DONE
  findings: 4
    high  securion.python.sql-injection.string-concat      app.py:9:5
    high  securion.python.command-injection.shell-true     app.py:14:12
    high  securion.python.sql-injection.string-concat      app.py:22:5
    high  securion.secret.github-token                     config.py:1:15
  exit 1
```

Detection quality, measured against the fixtures rather than asserted:

| Fixture | Semgrep findings | Expected |
|---|---|---|
| `tests/fixtures/codebase/vulnerable.py` | 3 (2 SQLi, 1 command injection) | 3 |
| `tests/fixtures/codebase/fixed.py` | 0 | 0 |

Source locations are real, not synthesised: `app.py:9:5` and `app.py:14:12` are
the actual columns Semgrep reported, preserved through parsing, SQLite storage,
and both renderers.

Exit codes verified against the contract:

| Situation | Exit |
|---|---|
| Findings present | 1 |
| Clean scan, engine ran | 0 |
| No engine could run (dependency check without consent) | 4 |
| Invalid path, adapter, profile or check name | 2 |

Report contents verified: `index.html`, `report.json`, `metadata.json`,
`raw/semgrep/semgrep.json`. HTML has no external `src`/`href`, escapes scanner
text, and the committed-secret test value does not appear in it.

## 4. Consent and network behaviour

`pip-audit` is the only adapter that reaches the network, and it reaches a public
advisory database, not the target. It **refuses to run** unless
`--allow-advisory-network` is passed. The refusal names the service and states
what would be sent, so consent is informed rather than implied:

> Dependency analysis needs network access to the PyPI advisory database (via
> pip-audit). Consent is required: passing --allow-advisory-network sends the
> package name and version of each direct dependency to that service and nothing
> else. No source code, path or file content leaves this machine.

`--fix` is never passed: SecuriON reports an available upgrade and does not
modify the dependency set.

## 5. Known limitations

1. **No web or mobile adapters.** ZAP and MobSF are Phase 3 and 4.
2. **`securion-secrets` is pattern-based.** It finds recognised token formats,
   private-key blocks, and literal credential assignments. It does not understand
   entropy or context, so an unusual secret format will be missed, and a
   high-entropy non-secret may produce a `needs_review` candidate. Rules live in
   `adapters/secrets.py::_RULES` and are easy to extend.
3. **pip-audit reports no severity.** Every dependency finding is `unknown`.
   Assigning a CVSS score would be fabricating a judgement the engine did not make.
4. **Rule pack covers Python only.** `src/securion/rules/python/security.yaml`. JavaScript,
   Java and Kotlin rules are needed for Android source in Phase 4.
5. **The real-engine tests are slow** (~4 minutes total, dominated by Semgrep's
   per-process startup). Mark them `-m "not engine"` for a ~1m45s run.
6. **`code scan --profile` accepts `static` only.** A non-static profile is
   rejected rather than silently treated as static.
7. **Raw artifacts for `securion-secrets` are never written** — a dump of a
   secrets scan is itself a secret store. The `raw/` directory exists but stays
   empty for that adapter.
8. **No SARIF export yet.** Phase 6.

## 6. Deviations and decisions recorded

| Item | Decision | Reason |
|---|---|---|
| Secrets engine | Built-in, not Gitleaks | ADR-016: avoids a second process, guarantees redaction at the source |
| Rule source | Vendored pack under `rules/`, not a registry pack | Scans work offline; the ruleset hash records exactly what ran |
| pip-audit default | Off, opt-in | ADR-004: local-first, explicit consent for external services |
| Semgrep severity `ERROR` | Mapped to `high`, never `critical` | The engine does not claim criticality |
| Dependency findings | `severity=unknown`, `validation_status=confirmed` | Severity is unknown; the advisory match itself is evidence-backed |
| Semgrep duplicate advisories | Deduped by `(package, advisory id)` | pip-audit lists one advisory once per affected range |

## 7. Next phase

Phase 3 per `IMPLEMENTATION_PLAN.md`: passive HTTP checks, TLS assessment, and the
OWASP ZAP adapter behind the same `Adapter` contract. Requirements carried
forward:

- The scope gate must issue every outbound request; an adapter never receives a
  raw HTTP client.
- ZAP's active scan stays behind explicit authorization, a bounded target scope,
  and a request budget.
- Version detection, execution status and raw output follow the same pattern as
  Phase 2, including `NOT_RUN` when the engine is absent.
