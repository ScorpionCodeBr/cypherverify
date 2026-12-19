# Shared Artifact Schemas / Contratos de Schema Compartilhados

This document defines the canonical offline JSON contract shared across the
**ScorpionCodeBr** ecosystem. Any tool can produce artifacts, and
**CypherVerify** acts as the single deterministic conformance judge.

Este documento define o contrato JSON canônico offline compartilhado entre os
projetos do ecossistema **ScorpionCodeBr**. Qualquer ferramenta pode produzir
artefatos, e o **CypherVerify** atua como juiz único e determinístico de
conformidade.

---

## 1. Canonical JSON Rule / Regra de JSON Canônico

All hashes and signatures are computed over UTF-8 bytes encoded with:

```python
json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
```

For self-hashed envelopes, the top-level `"sha256"` field is computed over the
canonical JSON of the **exact same object without the `"sha256"` key**.

Para envelopes com hash próprio, o campo `"sha256"` na raiz é calculado sobre o
JSON canônico do **mesmo objeto sem a chave `"sha256"`**.

---

## 2. Signed Envelopes (Ed25519) / Envelopes Assinados

Domain separation prevents cross-protocol signature replay. The signed message
is always `domain_prefix + canonical_json(payload)`.

| Schema | Producer | Domain Prefix | Pubkey Field | Extra Checks |
|---|---|---|---|---|
| `cypherlibrary-collection-v1` | `cypherlibrary` | `b"cypherlibrary-collection-v1\n"` | `payload.curator` | optional `pseudonym` match |
| `cypherverify-manifest-v1` | `cypherverify` | `b"cypherverify-manifest-v1\n"` | `payload.signer` | optional file SHA-256 verification |
| `crono-campo-bundle-v1` | `crono-campo` | `b"crono-campo-bundle-v1\n"` | `payload.author` | bundle `sha256`, every Merkle proof (`0x00`/`0x01`), full root recomputation |

---

## 3. Self-Hashed Envelopes / Envelopes Autohash (`sha256`)

| Schema | Producer | Purpose |
|---|---|---|
| `crono-campo-anchor-request-v1` | `crono-campo` | Compact Merkle-root anchoring request for `cronohash`, `forensic-email` or OpenTimestamps |
| `crono-campo-mesh-manifest-v1` | `crono-campo` | Chunk manifest for store-and-forward transport (optionally calibrated by `partition_sim`) |
| `crono-campo-mesh-chunk-v1` | `crono-campo` | Individual base64 chunk verified by `data_sha256` and `sha256` |
| `satoshi-bench-report-v1` | `satoshi-bench` | Deterministic stress-test matrix |
| `satoshi-bench-calibration-v1` | `satoshi-bench` | Comparison vs real sibling reports + proposals (`requires_human_approval: true`) |
| `satoshi-bench-profiles-v1` | `satoshi-bench` | Profile set produced only after explicit human approval (`satoshi-bench apply`) |
| `cypherverify-batch-v1` | `cypherverify` | Deterministic conformance report over a directory tree (no timestamps) |

---

## 4. Legacy `schema_version: 1` Reports / Relatórios `schema_version: 1`

Recognised by shape in `cypherverify.interop.classify_legacy_report` and
verified via their canonical top-level `sha256`:

- `satoshi-dollar/stress-matrix`: keys `parameters`, `summary`, `scenarios`
- `btcdown-inverse-token/volatility-drag`: keys `leverage`, `regimes`
- `resilientmesh-protocol/partition-sim`: keys `delivery_rate`, `latency_p95_s`, `total_messages`
- `satoshi-mirror/peg-series`: key `peg_series`, `series`, or `observations`

---

## 5. Design Constraints / Restrições de Projeto

- **Offline-first:** zero network calls, zero telemetry, no central server.
- **Deterministic:** identical inputs yield identical `sha256` digests.
- **Human-in-the-loop:** calibration emits proposals (`requires_human_approval: true`); never silent self-tuning.

---

## 6. OnionCoin Schemas (`v0.2`)

| Schema | Producer | Purpose |
|---|---|---|
| `onioncoin-session-v1` | `OnionCoin` (`onioncoin simulate`) | Deterministic devnet receipt including `QC Fee Split`, `SATD` multi-asset stream, and `ROLLOVER_COOP` |
| `onioncoin-cluster-v1` | `OnionCoin` (`onioncoin cluster-demo`) | 4-node TCP (`tokio::net`) + persistent-disk convergence receipt |
| `onioncoin-state-v1` | `OnionCoin` (`onion-node/store.rs`) | Atomic on-disk validator ledger snapshot (native + multi-asset conservation) |
| `satoshi-bench-onioncoin-economics-v1` | `satoshi-bench` (`onion-economics`) | Non-inflationary validator ROI, break-even, and burn-resilience report |
