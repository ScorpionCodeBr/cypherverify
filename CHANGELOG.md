# Changelog

All notable changes to CypherVerify are recorded here. Versions follow
semantic versioning; the package version in `pyproject.toml` and
`cypherverify.__version__` always agree.

## 0.2.0 — 2026-12-31

- Cross-project interoperability (previously documented as the `v0.2`
  feature set) is now the released version: full verification of
  `crono-campo-bundle-v1` bundles, classification and SHA-256 verification
  of sibling schemas, and the deterministic `cypherverify-batch-v1`
  directory audit.
- The `release-binaries` workflow now publishes a GitHub Release whenever a
  `v*` tag is pushed: the portable `.pyz` binaries for Linux, Windows and
  macOS are attached to the release together with their `.sha256` sidecars,
  after the release job re-checks every binary against its sidecar using
  the verifier itself. Anyone can repeat that check offline:
  `python3 cypherverify-<os>.pyz sha256 cypherverify-<os>.pyz --sidecar cypherverify-<os>.pyz.sha256`.
- Added `tests/test_interop_real_artifacts.py`: when sibling checkouts of
  `crono-campo` and `satoshi-bench` are present next to this repository,
  the suite generates real artifacts with their own CLIs and verifies them
  end to end (the same recipe as the `interop.yml` CI workflow); it skips
  cleanly when the siblings are absent.

## 0.1.0 — 2026-12-30

- Initial release: offline SHA-256 and sidecar verification with symlink
  refusal, signed Ed25519 manifests (`cypherverify-manifest-v1`) with
  directory verification, CypherLibrary signed collections, ecosystem
  schema interoperability, deterministic batch auditing, and the offline
  Web Crypto verification page.
