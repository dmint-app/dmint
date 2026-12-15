# Governance

Dmint is an open-source project licensed under the Apache License 2.0.

## Maintainer Model

- **Current Status**: Solo-authored Beta release (`v2.1.0`), actively welcoming contributors and co-maintainers (see [Issue #16](https://github.com/dmint-app/dmint/issues/16)).
- **Decision Making**: Changes to core security logic (policy matching, canonicalization, approval verification, storage locks, SSRF/TLS) require passing CI (`ruff`, `mypy`, full `pytest` with >=80% coverage, and mutation checks) plus maintainer review.
- **Becoming a Co-Maintainer**: Contributors who submit well-tested PRs or help triage security/web-integration issues can request co-maintainer access on Issue #16.

## Release Process

Releases are cut from `main` via signed or verified version tags (`v*.*.*`) matching `pyproject.toml` and `CHANGELOG.md`. PyPI publication is gated strictly on tags/releases with PEP 740 build attestations.
