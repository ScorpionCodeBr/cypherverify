# CypherVerify

**English** | [Português](README.pt-BR.md)

**CypherVerify** is an **offline universal verifier** for the ScorpionCodeBr ecosystem — designed to turn *"don't trust, verify"* into a single local command, with no internet or central server required (**zero external runtime dependencies**, Python 3.10+).

## What it is for in practice
Instead of using a separate verification script per repository, CypherVerify unifies cryptographic checks in one lightweight CLI (plus a static offline HTML page):
- **Installers and release binaries:** checks **SHA-256** digests and `.sha256` sidecar files before installing or running (refuses symlinks for safety).
- **Signed release manifests (`cypherverify-manifest-v1`):** verifies the **Ed25519** signature over canonical JSON and optionally verifies every file in the release directory (`--base-dir`).
- **CypherLibrary thematic collections (`cypherlibrary-collection-v1`):** validates curated lists of works signed offline by a curator.
- **Self-hashed JSON envelopes:** verifies reports from **`satoshi-bench`**, bundles from **`crono-campo`**, and any JSON envelope carrying a top-level `sha256` field.
- **Offline browser check:** open `web/index.html` locally to compute and compare SHA-256 via the Web Crypto API — no file ever leaves your device.

## Usage
```bash
# Verify a file against its .sha256 sidecar
python3 -m cypherverify.cli sha256 file.zip --sidecar file.zip.sha256

# Auto-detect and verify a signed collection or self-hashed JSON envelope
python3 -m cypherverify.cli verify classicos.collection.json

# Verify an Ed25519 manifest and check every file in a directory
python3 -m cypherverify.cli verify manifest.json --base-dir ./dist

# Sign a new Ed25519 release manifest
python3 -m cypherverify.cli sign-manifest --seed-hex <64-hex> --name my-app --release-version 1.0.0 --out manifest.json dist/*
```

## Honest limitation of v0.1.0
Cryptographic verification proves that a file **matches the given hash or signature**, but you still must confirm the **official public key** (or expected digest) through a trusted out-of-band channel.

## License
MIT — includes the pure-Python RFC 8032 Ed25519 implementation from `cypherlibrary` (MIT).
