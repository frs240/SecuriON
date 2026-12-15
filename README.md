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
                 v0.2.1

       Authorized testing only
```

## Install

The package is `securion-cli`; the command it installs is `securion`.

```bash
pip install securion-cli                # the CLI
pip install "securion-cli[engines]"     # plus Semgrep and pip-audit, the two engines
pip install "securion-cli[pdf]"         # plus PDF export
pip install "securion-cli[engines,pdf]" # both
```

**Already installed an older version?** A plain `pip install` will not replace it — it
reports `Requirement already satisfied` and changes nothing. Add `--upgrade`, and install
the extra in the same command (an extra is a property of the version being installed):

```bash
pip install --upgrade "securion-cli[engines]"
securion --version                      # confirm it moved
```

**If `securion` is not recognized**, pip installed the command into a scripts directory
that is not on your `PATH` — it says so during the install. Either run
`python -m securion` (always works, no `PATH` change), or add the directory pip named:

```powershell
# PowerShell, Windows. Reopen the terminal afterwards.
$dir = "$env:APPDATA\Python\Python314\Scripts"
[Environment]::SetEnvironmentVariable(
    "Path", [Environment]::GetEnvironmentVariable("Path", "User") + ";$dir", "User")
```

Every `securion ...` below also works as `python -m securion ...`.

Python 3.11+ on Windows and Linux. Tested on 3.11–3.14; macOS is untested.

## Start the CLI

```bash
securion
```

With no arguments in a terminal, SecuriON opens its menu:

```
SecuriON - select an assessment:

[1] Web Application Pentest
[2] Mobile Application Pentest
[0] Exit
```

Both menu entries are placeholders today: choosing one prints `NOT IMPLEMENTED` and
returns to the menu, because nothing is simulated. The commands below are what actually
run. Outside a terminal — in a pipeline, or in CI — the same command prints help
instead of prompting, so it can never hang a script.

`securion --help` lists every command and option. `securion --version` prints the
version. `securion doctor` reports what this machine can actually do.

### About engines

SecuriON orchestrates separate tools; installing it does not install all of them.
`[engines]` covers the two that are pip packages — Semgrep for SAST and pip-audit for
dependencies. The rest are their own runtimes:

| Engine | Why not in the extra |
|---|---|
| OWASP ZAP | A Java daemon, not a Python package |
| MobSF | A server, usually in Docker |
| ADB | Part of the Android SDK Platform Tools |

`securion doctor` reports what is present and what each missing engine would enable, and
`securion engines info <engine>` gives its official source. `securion setup semgrep`
installs the one pip package, after showing the exact command; nothing installs without
`--yes`, privileges are never elevated, and `PATH` is never edited. A check whose engine
is missing is `NOT RUN` with the reason — never silently skipped, never a false pass.

ZAP needs a Java 17+ daemon running, and MobSF a server (usually Docker); SecuriON
connects to them, it does not start them. `securion setup --check` exits `0` when
everything is ready and `3` when something is not, so it can gate a pipeline.

## Try it in 30 seconds

This works on a fresh install with **no engines**, because the secret scanner is built
in. It is the one check that never depends on something you have to install:

```bash
mkdir -p /tmp/demo && cat > /tmp/demo/config.py <<'PY'
DB_PASSWORD = "not-a-real-password-0001"
API_KEY = "not-a-real-api-key-0001"
PY

securion code scan --path /tmp/demo --checks secrets
```

```
Findings (2)
   1. HIGH Hardcoded credential assignment
      config.py:1:16
      rule securion.secret.generic-credential via securion-secrets
   2. HIGH Hardcoded credential assignment
      config.py:2:12
      rule securion.secret.generic-credential via securion-secrets
```

That is the real output, not an illustration. Exit code `1` means findings were found;
the matched values are withheld from the report by design. The demo uses placeholder
strings on purpose — a credential-shaped literal cannot live in a README without a
scanner, this one or GitHub's, flagging the README.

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

`code scan` takes `--checks sast,secrets,dependencies` to run a subset, which is how the
demo above avoids needing any engine. Per-command options are in `securion <command>
--help`, where they cannot go stale.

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
