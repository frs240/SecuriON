# SecuriON

**Web and Android security assessment, run from one CLI you control.**

[![CI](https://github.com/frs240/SecuriON/actions/workflows/ci.yml/badge.svg)](https://github.com/frs240/SecuriON/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/securion-cli)](https://pypi.org/project/securion-cli/)
[![Python](https://img.shields.io/pypi/pyversions/securion-cli)](https://pypi.org/project/securion-cli/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

SecuriON coordinates established scanners — OWASP ZAP, Semgrep, MobSF, pip-audit — and
its own checks behind one scope model, one finding model and one report. What it adds
is not another scanner: it is the part around them that decides what may be tested,
records why, and refuses to report a check that never ran as a pass.

```
  ____              _ ____   ___  _   _
 / ___|  ___  ___  | |  _ \ / _ \| \ | |
 \___ \ / _ \/ __| | | |_) | | | |  \| |
  ___) |  __/ (__  | |  _ <| |_| | |\  |
 |____/ \___|\___| |_|_| \_\\___/|_| \_|

       SecuriON Security Assessment
                 v0.2.0

       Authorized testing only
```

## Install

```bash
pip install securion-cli              # from PyPI
pip install "securion-cli[pdf]"       # with PDF export
securion doctor                       # what is installed and usable
```

Python 3.11–3.13 on Windows and Linux. macOS is untested.

Engines are **separate tools** and are never installed for you. `securion doctor` shows
which are present; `securion engines list` lists all six with their official source.
`securion setup semgrep --yes` installs the one that ships as a pip package. Nothing is
downloaded without `--yes`, and no privilege is ever elevated.

## Try it in 30 seconds

This works on a fresh install with **no engines**, because the secret scanner is built
in. It is the one check that never depends on something you have to install:

```bash
mkdir -p /tmp/demo && cat > /tmp/demo/config.py <<'PY'
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
GITHUB_TOKEN = "ghp_00000000000000000000000000000000000000"
PY

securion code scan --path /tmp/demo --checks secrets
```

```
Findings (2)
   1. HIGH AWS access key id
      config.py:1:12
      rule securion.secret.aws-access-key via securion-secrets
   2. HIGH GitHub token
      config.py:2:17
      rule securion.secret.github-token via securion-secrets
```

That is the real output, not an illustration. Exit code `1` means findings were found;
the values themselves are withheld from the report by design.

SAST needs Semgrep, and dependency analysis needs pip-audit. `securion doctor` says
which are present, and a check whose engine is missing is reported `NOT RUN` with the
reason — never silently skipped, never a false pass.

## Four things to scan

```bash
securion code scan --path ./repo                            # SAST, secrets, dependencies
securion web scan --url https://staging.example.test --scope ./scope.yaml
securion mobile scan --apk ./app.apk                        # compiled manifest, no Java
securion mobile source --path ./android-project             # Java/Kotlin rules
```

| | What it does | Reaches the network |
|---|---|---|
| `code scan` | Semgrep rule packs, built-in secret scanner, pip-audit | only with `--allow-advisory-network` |
| `web scan` | 22 passive checks per response: headers, cookies, CORS, TLS, mixed content, exposed config | yes — scope file required |
| `mobile scan` | reads the APK's compiled binary manifest; no decompiler, nothing executed | only with `--mobsf` |
| `mobile source` | Java/Kotlin rules, plus the Gradle dependency inventory | no |

Then:

```bash
securion report show <scan-id>                              # terminal summary
securion report export <scan-id> --format html|json|sarif|pdf
securion report compare <baseline-id> <current-id>          # what changed, and why
```

Reports go to `<data-dir>/reports/<scan-id>/`, and the terminal view, the HTML, the
JSON and the SARIF all come from that one persisted result. Export never re-scans.

## What it will not do

This is the section worth reading before trusting a green result.

- **It will not test without authorization.** A web scan refuses every request without
  a scope file. Every redirect hop is re-authorized, so a redirect to another host —
  including a metadata address such as `169.254.169.254` — is refused, not followed.
- **It will not guess a credential.** Identifier enumeration, credential stuffing and
  brute force are out of scope and unimplemented.
- **It will not break things.** No destructive, denial-of-service or data-exfiltration
  tests. TLS verification is never weakened for client traffic.
- **It will not fill a gap with a plausible answer.** A check whose engine is absent is
  `NOT RUN` with the reason. A finding whose engine reported no line number says
  `Location unavailable`. A metric with no denominator is `undefined`, never 0% or 100%.
- **It will not call a clean scan secure.** No findings means "nothing was detected by
  the checks that ran", and every report says so.

Not implemented, and never simulated — each exits `3` with `NOT IMPLEMENTED`: ZAP's
active scanner, authentication flows, API security, business logic, Android runtime
testing, and CVE matching for Android dependencies.

## Two things that need input from you

**Comparing two accounts** (IDOR / BOLA / BFLA). SecuriON cannot invent credentials, so
you supply two accounts you are authorized to use:

```bash
cp config/identities.example.yaml ./identities.yaml   # fill in two test accounts
securion web scan --url https://staging.example.test/ \
    --scope ./authorized-scope.yaml --identities ./identities.yaml
```

It sends the URLs you list with each identity and reports what differs. Credential
values appear in no report, log or scan record, and response bodies are compared by
hash and never stored.

**The scope file** is the authorization record — the engagement owner, the purpose, the
expiry, the hosts and ports, and the limits. `config/authorized-scope.example.yaml`
shows the shape. Copy it outside version control and fill in the real engagement.

## Exit codes

`0` clean · `1` findings · `2` bad input · `3` dependency missing or not implemented ·
`4` engine error · `5` cancelled · `6` internal error

Status is always a word (`DONE`, `NOT RUN`, `ERROR`) as well as a colour, and redirected
output is plain ASCII — so a check that never ran cannot be mistaken for a pass, and
`--format json` stays machine-readable in a pipe.

## Checking its own accuracy

```bash
python scripts/evaluate_corpus.py
```

Scores a hand-labelled vulnerable/fixed corpus: precision, recall, F1 and
false-positive rate per category. The current score is perfect on all twelve cases —
and that is **not** an accuracy claim. Twelve hand-written fixtures written for the
rules in this repository are the easiest corpus a scanner can face. The harness says so
in its own output, every time.

## Development

```bash
python -m pytest                      # 1200+ tests; engine-dependent ones skip
python -m ruff check . && python -m ruff format .
python scripts/check_push_safety.py   # no credential-shaped literal in any commit or blob
```

Contributions: [`CONTRIBUTING.md`](CONTRIBUTING.md). Reporting a vulnerability:
[`SECURITY.md`](SECURITY.md). Working documents — the release procedure, the engine
setup matrix, the licence inventory and the implementation audit — live in `docs/` and
`securion-blueprint/` in the development tree, and are not part of this repository.

## License

MIT — see [LICENSE](LICENSE). SecuriON bundles no engines; each is a separate tool
under its own licence.
