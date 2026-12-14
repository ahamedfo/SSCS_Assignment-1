# CI and release automation

## Continuous integration

`.github/workflows/ci.yml` runs on every pull request targeting main and on pushes to main.
The Python 3.11 and 3.14 jobs install locked Poetry dependencies, validate metadata, check Ruff formatting and lint, check mypy types, run Bandit, and run pytest with coverage.
The 75% coverage threshold is configured in pyproject.toml.
XML and HTML coverage reports are uploaded even when tests fail, when those files exist.
A separate TruffleHog job scans commits between the event's base and head.
Credential verification is disabled so candidate secrets are not transmitted to their providers.
Any detected candidate secret, scan error, or failed quality check fails CI.

## Continuous delivery

`.github/workflows/cd.yml` runs when a tag beginning with v is pushed.
It rejects tags that do not match the package's major.minor.patch version and commits outside main's history.
It reruns quality checks, builds with Poetry, and installs the wheel in a separate environment without development tools.
CycloneDX inventories that installed runtime and validates the generated JSON SBOM.
Dependency versions reflect the Ubuntu / Python 3.14 release environment; other platforms may resolve different transitive versions.

The build job has read-only repository permissions.
A separate release job downloads the build artifact and uses GitHub's OIDC identity to sign an SBOM attestation with the official actions/attest action.
That job receives only the repository, attestation, artifact metadata, and OIDC permissions needed to publish the release and attestation.
It uploads the SBOM and bundle as workflow artifacts and publishes the wheel, source distribution, SBOM, bundle, and SHA256SUMS as GitHub release assets.
Actions are pinned to immutable commit hashes.

After changing the version and merging through a pull request, release with:

```sh
git switch main
git pull --ff-only
poetry version --short
git tag v0.2.0
git push origin v0.2.0
```

Use a new version for later releases rather than moving an existing tag.
The CD workflow publishes to GitHub Releases.
The original Assignment 4 package and version remain available on PyPI.

## Verify a downloaded release

```sh
gh release download v0.2.0 --repo ahamedfo/SSCS_Assignment-1 --dir release-check
cd release-check
sha256sum --check SHA256SUMS
gh attestation verify rekor_monitor_af4074-0.2.0-py3-none-any.whl \
  --repo ahamedfo/SSCS_Assignment-1 \
  --predicate-type https://cyclonedx.org/bom \
  --signer-workflow ahamedfo/SSCS_Assignment-1/.github/workflows/cd.yml
```

On macOS, use `shasum -a 256 -c SHA256SUMS` for the checksum step.
Verification must also confirm that the signed predicate equals the SBOM distributed with the release.
A successful attestation check establishes the artifact digest and workflow identity; it does not establish that the software is free of vulnerabilities.

## Repository badges

The build badge follows the CI result on main.
`.github/workflows/scorecard.yml` publishes OpenSSF Scorecard results on main updates and weekly.
The Scorecard badge reads the latest result from the official API.
The Best Practices badge reads the repository's [self-assessment record](https://www.bestpractices.dev/projects/18160) from the OpenSSF badge service.
Its displayed status reflects that record, including unmet or unanswered criteria.
