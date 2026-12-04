# Build and verify a release

Run the quality checks in CONTRIBUTING.md first.
All commands below run from the repository root unless a different directory is shown.
Use the same version in pyproject.toml, the wheel, and the GitHub release tag.

## Build and test outside the source checkout

```sh
poetry install
poetry check --lock
poetry build
poetry run python -m venv /tmp/rekor-monitor-release-check
/tmp/rekor-monitor-release-check/bin/python -m pip install dist/rekor_monitor_af4074-0.1.0-py3-none-any.whl
cd /tmp
/tmp/rekor-monitor-release-check/bin/rekor-monitor --help
```

Return to the repository root before generating the SBOM.
Use a new, empty virtual environment for each release check.
The wheel contains the rekor_monitor_af4074 package and distribution metadata.
Tests remain in the repository and run through Poetry.
Only requests and cryptography are declared as direct runtime dependencies.

## Generate the SBOM

```sh
uv venv --python .venv/bin/python /tmp/rekor-monitor-runtime
uv pip install --python /tmp/rekor-monitor-runtime/bin/python dist/rekor_monitor_af4074-0.1.0-py3-none-any.whl
poetry run cyclonedx-py environment /tmp/rekor-monitor-runtime/bin/python \
  --pyproject pyproject.toml --mc-type library --spec-version 1.6 --output-format JSON \
  --output-file dist/rekor-monitor-af4074-0.1.0.cdx.json
```

Install uv for the runtime-only environment commands above.
Unlike a standard venv seeded with pip, this environment contains only the installed wheel and its runtime dependencies.
This inventories the installed wheel and its resolved runtime dependencies.
The CycloneDX generator is a development dependency and is not installed in that environment.
The SBOM records this environment's dependency versions; versions selected on another platform may differ.

## Attest and verify

```sh
cosign attest-blob --yes --type cyclonedx \
  --predicate dist/rekor-monitor-af4074-0.1.0.cdx.json \
  --bundle dist/rekor-monitor-af4074-0.1.0.sigstore.json \
  dist/rekor_monitor_af4074-0.1.0-py3-none-any.whl

cosign verify-blob-attestation --type cyclonedx \
  --certificate-identity 45969089+ahamedfo@users.noreply.github.com \
  --certificate-oidc-issuer https://github.com/login/oauth \
  --bundle dist/rekor-monitor-af4074-0.1.0.sigstore.json \
  dist/rekor_monitor_af4074-0.1.0-py3-none-any.whl
```

Sign in with the ahamedfo GitHub account when prompted.
The identity below is the GitHub account email recorded in this release certificate.
The bundle contains the signed statement, certificate, and transparency log verification material.
Verification checks the wheel digest and expected signing identity, without disabling signature or transparency log checks.
The signed predicate must also match the published SBOM.
A valid attestation establishes integrity and signing identity; it does not prove the software is free of vulnerabilities.

## Publish

Configure the PyPI token through Poetry's credential prompt or keyring without committing credentials.
Run `poetry publish` and install the package by name in another clean virtual environment.
Confirm the PyPI wheel has the same SHA-256 digest as the locally verified wheel.
Create GitHub release `v0.1.0` from the tested commit with the wheel, SBOM, and bundle as release assets.
Submit the PyPI project link, GitHub release link, and separate Part 3 answers PDF on Brightspace.
