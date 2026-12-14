# Releasing SecuriON

Two ways to publish. **Path A** is automated and needs a one-time setup on your PyPI
account. **Path B** is manual and works immediately if you have a PyPI API token.

Everything else is already prepared: the package metadata, the licence expression, the
workflow, and the checks that verify the artifacts before anything is published.

---

## Before either path: set the version

Two files must agree, and the workflow refuses a tag that does not match them.

```bash
# 1. pyproject.toml
version = "0.2.0"

# 2. src/securion/__init__.py
__version__ = "0.2.0"

# 3. Move CHANGELOG.md's [Unreleased] entries under a new heading
## [0.2.0] - 2026-12-15
```

Then verify locally. Every command below should pass before you tag.

```bash
python -m pytest                  # 1200+ tests; engine-dependent ones skip when absent
python -m ruff check .            # lint
python -m ruff format --check .   # formatting
python -m build --outdir dist     # builds wheel + sdist
python -m twine check dist/*      # metadata PyPI will render
python scripts/check_push_safety.py
```

---

## Path A — Trusted Publishing (recommended; no token to leak)

PyPI verifies the workflow's OIDC identity, so no API token exists anywhere.

### A1. Claim the name and configure the publisher (once)

1. Sign in at <https://pypi.org> and go to
   <https://pypi.org/manage/account/publishing/>.
2. Add a **pending publisher** (this claims `securion-cli` for your account) with:

   | Field | Value |
   | --- | --- |
   | PyPI project name | `securion-cli` |
   | Owner | `frs240` |
   | Repository name | `SecuriON` |
   | Workflow name | `release.yml` |
   | Environment name | `pypi` |

3. On GitHub: **Settings → Environments → New environment**, name it `pypi`. Adding
   required reviewers here turns publishing into an approval step.

### A2. Release

```bash
git tag v0.2.0
git push origin v0.2.0
```

`.github/workflows/release.yml` then:

| Job | What it does |
| --- | --- |
| `build` | Builds the wheel and sdist; runs `twine check`; asserts the tag matches `pyproject.toml`; asserts every artifact ships both rule packs and the redaction module; installs the wheel into an empty environment and runs it there |
| `publish` | Creates the GitHub release with those artifacts attached |
| `pypi` | Uploads to PyPI through Trusted Publishing |

`pypi` is a separate job, so if the publisher is not configured yet the GitHub release
still completes and only that job fails.

---

## Path B — Manual upload with an API token

Use this if you would rather not configure Trusted Publishing, or to publish once from
your own machine.

### B1. Create a token (once)

<https://pypi.org/manage/account/token/> — scope it to the `securion-cli` project. For
the very first upload there is no project to scope to yet, so a first release either
uses an account-wide token or goes through the pending publisher in A1.

Store it outside the repository, in one of:

```bash
# ~/.pypirc
[pypi]
username = __token__
password = pypi-AgEIcHlwaS5vcmc…      # your token

# or environment variables
export TWINE_USERNAME=__token__
export TWINE_PASSWORD=pypi-AgEIcHlwaS5vcmc…
```

Never commit it. `.gitignore` excludes `.env`, `*.pem` and `credentials.json`, and
`scripts/check_push_safety.py` fails a push containing a credential-shaped string.

### B2. Upload

```bash
python -m build --outdir dist
python -m twine check dist/*

# TestPyPI first is optional but cheap: it shows how the page will render.
python -m twine upload --repository testpypi dist/*

# Real upload
python -m twine upload dist/*
```

Install what you published, from the public index:

```bash
python -m pip install securion-cli
python -m pip install "securion-cli[pdf]"
```

### B3. If the upload is rejected

| Message | Meaning |
| --- | --- |
| `File already exists` | That version is published and PyPI does not allow overwriting. Bump the version; do not try to force it. |
| `Invalid or non-existent authentication information` | Token wrong, or `TWINE_USERNAME=__token__` missing. |
| `The user … is not allowed to upload to project` | The token is scoped to a different project. |
| `400 Bad Request: metadata` | `python -m twine check dist/*` will name the field. |

A version can be **yanked** (<https://pypi.org/manage/project/securion-cli/releases/>)
but not deleted or replaced. Yanking hides it from new installs while leaving existing
pins working — which is the right response to a bad release, and why TestPyPI first is
worth the two minutes.

---

## What the workflow verifies, and why each check exists

Every one of these caught a real defect during development.

| Check | The defect it would catch |
| --- | --- |
| Tag matches `pyproject.toml` | Publishing `0.2.0` artifacts from a `v0.3.0` tag |
| `twine check` | A README or metadata field PyPI will reject |
| Artifact contains `securion/rules/*/security.yaml` | A wheel that installs but cannot scan — the rule packs once lived outside the package |
| Artifact contains `securion/evidence/redact.py` | An unanchored `.gitignore` rule once kept the redaction module out of git entirely |
| Install into an empty environment and run it | A dependency imported but never declared; `click` and `defusedxml` were both real cases |
| Audit the declared requirements only | An advisory in `pip` itself failing the job over a package SecuriON neither ships nor imports |

---

## After publishing

```bash
python -m pip install --upgrade securion-cli
securion --version
securion doctor
```

Then mark the GitHub release, and put anything a user must know in the release notes —
a changed exit code, a new required flag — rather than only in `CHANGELOG.md`.

## What is never published

The engines. `securion-cli` is the orchestrator; OWASP ZAP, MobSF, Semgrep, Gitleaks,
OSV-Scanner and ADB are separate tools under their own licences, listed in
[`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md). Installing SecuriON never
installs them.
