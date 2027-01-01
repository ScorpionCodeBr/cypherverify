# Changelog

All notable changes to CypherVerify are recorded here. Versions follow
semantic versioning; the package version in `pyproject.toml` and
`cypherverify.__version__` always agree.

## 0.2.2 — 2027-01-01

- Fixed hostile-JSON handling: deeply nested JSON made the parser raise
  `RecursionError`, which escaped every error handler and crashed the CLI
  with a traceback — including aborting a whole `batch` run. All JSON
  artifact parsing now goes through one loader that converts parse
  failures (malformed, undecodable, or excessively nested) into a clean
  `VerifyError` rejection, and `verify_manifest_file` rejects a
  non-object JSON root with a normal failed verdict instead of an
  exception. Verdicts for well-formed artifacts are unchanged; hostile
  files are still rejected, now without a traceback.
- Added `tests/test_hostile_inputs.py` with regression tests for the
  deep-nesting, malformed-JSON, non-object-root, batch and CLI paths.

## 0.2.1 — 2026-12-31

- Fixed the exit-code contract of the portable `.pyz` binaries: the
  0.2.0 zipapp was built with `python -m zipapp -m
  "cypherverify.cli:main"`, whose generated entry point discards the
  CLI's return value, so a failed verification printed its verdict but
  still exited 0. The zipapp is now built from the versioned entry
  point in `packaging/__main__.py`, which exits with the CLI's return
  value (0 = verified, nonzero = failed/error), and the release
  workflow asserts both outcomes — including a tampered-copy control —
  on every build. Anyone who checked a 0.2.0 binary only by exit code
  should re-check with 0.2.1 or read the printed verdict.
- Added `cypherverify/__main__.py`, so `python -m cypherverify` works
  with the same exit-code contract as the console script.
- Added `tests/test_zipapp_exit_codes.py`, which rebuilds the zipapp
  the same way as the release workflow and pins the exit codes.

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
