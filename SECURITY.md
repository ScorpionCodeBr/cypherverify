# Security Policy / Política de Segurança

## Scope & Honest Status / Escopo e Estado Real

**CypherVerify** is the offline deterministic conformance verifier for the
ScorpionCodeBr ecosystem (SHA-256 sidecars, Ed25519 release manifests,
CypherLibrary collections, Crono Campo Merkle bundles, and canonical self-hashed
JSON reports).

- Refuses symlinks (`os.lstat`) and enforces explicit file-size caps
  (`MAX_JSON_BYTES = 10 MiB`, `MAX_BATCH_FILES = 10_000`).
- Pure-Python `_ed25519.py` used by `sign-manifest` is **not constant-time**;
  run manifest signing only on trusted offline machines.
- Cryptographic verification proves artifact integrity against a declared
  digest or public key; **key authenticity** (trusting *whose* public key
  signed a manifest) remains the verifier's responsibility out-of-band.

O **CypherVerify** verifica integridade offline, recusa symlinks e aplica
limites estritos de tamanho. A assinatura em Python puro (`sign-manifest`) não é
tempo-constante e deve rodar apenas em máquina confiável offline.

## Reporting a Vulnerability / Como Reportar Falhas

Use GitHub **Private Vulnerability Reporting** ("Report a vulnerability" in the
**Security** tab) with a minimal malformed artifact or test case.
