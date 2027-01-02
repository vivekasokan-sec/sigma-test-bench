# Changelog

## Unreleased

## 0.1.2 - 2027-01-02

- Changed the release workflow to generate the CycloneDX SBOM with cyclonedx-bom 9.0.2, installed from a hashed lock into a separate virtual environment. The previous generator used an older cyclonedx-bom that depended on `pkg_resources`, which current setuptools no longer provides.
- v0.1.1 was tagged but had no published release because its SBOM step failed, which also skipped attestation. 0.1.2 includes all of the 0.1.1 fixes listed below.

## 0.1.1 - 2027-01-02

- Fixed the type annotation of the YAML loader so type checking passes with the updated PyYAML stubs.
- Pinned types-pyyaml to 6.0.12.20261230 for development and refreshed the runtime lock to pySigma 2.5.0.
- Updated pySigma to 2.5.0, python-evtx to 0.8.1, ruff to 0.17.8, and mypy to 2.5.0.
- Docs and licence notices.
- The public-corpus file keeps match counts without rule ids or titles.
- The lab password comes from `LAB_PASSWORD` or is generated for that run, and is not stored in the repository.

## 0.1.0 - 2026-12-15

- Evaluate one Sigma rule at a time against labelled JSONL events with pySigma 2.4.0.
- Report true and false positives and negatives, precision, recall, and the false-positive rate.
- Lint rules for required fields, retired aggregation syntax, unknown modifiers, and ATT&CK tags against an Enterprise ATT&CK v20.1 index.
- Fail a regression run when recall drops or false positives rise against a saved baseline.
- Write Markdown, JUnit XML, and SARIF 2.1.0.
- Ship 14 original Windows and Linux example rules with synthetic labelled events.
- Score a pinned public SigmaHQ tree against pinned public EVTX samples at verify time, and record aggregate counts only.
- Record a three-machine lab (`VIVEKA-DC`, `VIVEKA-FTS`, `VIVEKA-CL1`) and score the captured Linux command lines separately from the sample pack.
- Add `make verify`, a digest-pinned container image, CodeQL, OpenSSF Scorecard, Dependabot, and a tag-only SBOM and provenance workflow.
- Pin setuptools 84.2.1 (PYSEC-2026-3447). The release workflow builds the SBOM and wheel before a separate job attests them.
