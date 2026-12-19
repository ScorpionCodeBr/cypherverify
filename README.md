# CypherVerify

**English** | [Português](README.pt-BR.md)

Offline universal verifier for the ScorpionCodeBr ecosystem (**zero external runtime dependencies**, pure Python 3.10+ stdlib).

## What it verifies
- **SHA-256 digests** and `.sha256` sidecar files (refuses symlinks).
- **Signed release manifests** (`cypherverify-manifest-v1`, Ed25519 over canonical JSON + file tree check).
- **CypherLibrary thematic collections** (`cypherlibrary-collection-v1`, Ed25519).
- **Self-hashed JSON envelopes** (e.g., reports and audit payloads carrying a top-level `sha256` field).
- **Browser offline page:** open `web/index.html` locally to verify SHA-256 using Web Crypto without uploading any file.

## Usage
```bash
python3 -m cypherverify.cli sha256 file.zip --sidecar file.zip.sha256
python3 -m cypherverify.cli verify classicos.collection.json
python3 -m cypherverify.cli verify manifest.json --base-dir ./dist
```

## License
MIT — includes the pure-Python RFC 8032 Ed25519 implementation from `cypherlibrary` (MIT).
