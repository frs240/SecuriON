# Releasing

Two things cannot be done from inside this repository, and both are the owner's:

1. **The repository URL.** `pyproject.toml` carries `https://github.com/OWNER/REPOSITORY`
   as a deliberate placeholder. A published PyPI page with a guessed URL would be a real
   broken link, so it is not guessed. Replace `OWNER/REPOSITORY` in `pyproject.toml` and
   in the README before the first release.
2. **The PyPI project.** The name `securion-cli` was still unclaimed on PyPI when this
   was written. Claiming it and configuring a trusted publisher is a manual step.

Everything else is automated.

## What the workflow does

`.github/workflows/release.yml` runs on a tag matching `v*`:

| Job | Steps |
| --- | --- |
| `build` | Build the wheel and sdist; `twine check`; assert the tag matches `pyproject.toml`; assert every artifact ships both rule packs and the redaction module; install the wheel into an empty environment and run it; upload the artifacts |
| `publish` | Create the GitHub release with those artifacts attached |
| `pypi` | Upload to PyPI through Trusted Publishing |

`pypi` is a separate job on purpose. Until the publisher is configured it fails at the
upload step, and the GitHub release still completes.

## One-time setup for the owner

1. Create the project on PyPI (or use a pending publisher at
   <https://pypi.org/manage/account/publishing/>) with:

   | Field | Value |
   | --- | --- |
   | PyPI project name | `securion-cli` |
   | Owner | your GitHub account or organisation |
   | Repository | this repository |
   | Workflow name | `release.yml` |
   | Environment name | `pypi` |

2. In GitHub, create an environment named `pypi` under Settings → Environments. Adding
   required reviewers there is what turns the publish step into an approval gate.

No API token is created, stored or rotated: PyPI verifies the workflow's OIDC identity.

## Preparing a release

```bash
# 1. Set the version in two places, which the workflow then checks against the tag.
#    pyproject.toml  -> version = "0.3.0"
#    src/securion/__init__.py -> __version__ = "0.3.0"

# 2. Move the CHANGELOG's [Unreleased] entries under a new "## [0.3.0] - YYYY-MM-DD".

# 3. Verify locally before tagging.
python -m pytest
python -m ruff check .
python -m build --outdir dist
python -m twine check dist/*

# 4. Tag and push.
git tag v0.3.0
git push origin v0.3.0
```

The workflow refuses a tag that does not match the package version, so a mismatch is
caught before anything reaches PyPI.

## Installing a release

```bash
python -m pip install securion-cli            # once published
python -m pip install "securion-cli[pdf]"     # with PDF export
python -m pip install "git+https://github.com/OWNER/REPOSITORY.git"   # from a tag or branch
```

## What is not published

The engines are not. `securion-cli` is the orchestrator; OWASP ZAP, MobSF, Semgrep,
Gitleaks, OSV-Scanner and ADB are separate tools with their own licences, and
`docs/THIRD_PARTY_LICENSES.md` records that. Installing SecuriON never installs them.
