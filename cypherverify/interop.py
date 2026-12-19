"""Cross-project interoperability checks for the ScorpionCodeBr ecosystem.

This module turns CypherVerify into the single *conformance judge* for JSON
artifacts exchanged between projects:

- ``crono-campo-bundle-v1``: Ed25519 signature (domain ``crono-campo-bundle-v1\\n``),
  bundle SHA-256, every Merkle inclusion proof **and** a full recomputation of
  the Merkle root from the declared entries (so no entry can be omitted).
- ``crono-campo-anchor-request-v1`` / ``crono-campo-mesh-manifest-v1``,
  ``satoshi-bench-report-v1`` / ``satoshi-bench-calibration-v1``: self-hashed
  envelopes with a known schema.
- Legacy ``schema_version: 1`` reports (``satoshi-dollar`` stress matrix,
  ``btcdown-inverse-token`` volatility drag, ``resilientmesh-protocol``
  partition simulation, ``satoshi-mirror`` peg series): classified by shape and
  verified through their top-level ``sha256``.

Everything is offline and deterministic: no network, no telemetry.
"""

from __future__ import annotations

import hashlib
import os
import stat
from pathlib import Path
from typing import Any

from . import _ed25519

CRONO_BUNDLE_SCHEMA = "crono-campo-bundle-v1"
CRONO_BUNDLE_DOMAIN = b"crono-campo-bundle-v1\n"
LEAF_PREFIX = b"\x00"
NODE_PREFIX = b"\x01"

BATCH_SCHEMA = "cypherverify-batch-v1"

#: Self-hashed schemas produced by sibling projects (verified via top-level sha256).
KNOWN_HASHED_SCHEMAS = {
    "crono-campo-anchor-request-v1": "crono-campo/anchor-request",
    "crono-campo-mesh-manifest-v1": "crono-campo/mesh-manifest",
    "crono-campo-mesh-chunk-v1": "crono-campo/mesh-chunk",
    "satoshi-bench-report-v1": "satoshi-bench/report",
    "satoshi-bench-calibration-v1": "satoshi-bench/calibration",
    "satoshi-bench-profiles-v1": "satoshi-bench/profiles",
    "satoshi-bench-onioncoin-economics-v1": "satoshi-bench/onioncoin-economics",
    "onioncoin-session-v1": "OnionCoin/session-receipt",
    "onioncoin-cluster-v1": "OnionCoin/tcp-cluster-receipt",
    "onioncoin-state-v1": "OnionCoin/validator-state",
    "cypherverify-batch-v1": "cypherverify/batch",
}

MAX_BATCH_FILES = 10_000


def _leaf(entry_sha256_hex: str) -> bytes:
    return hashlib.sha256(LEAF_PREFIX + bytes.fromhex(entry_sha256_hex)).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + left + right).digest()


def merkle_root_hex(entry_hashes: list[str]) -> str:
    """Recompute the crono-campo Merkle root (odd node duplicated)."""
    if not entry_hashes:
        raise ValueError("lista de folhas vazia")
    level = [_leaf(h) for h in entry_hashes]
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level), 2):
            left = level[i]
            right = level[i + 1] if i + 1 < len(level) else left
            nxt.append(_node(left, right))
        level = nxt
    return level[0].hex()


def verify_merkle_proof(entry_sha256_hex: str, proof: list[dict[str, str]], root_hex: str) -> bool:
    """Verify one domain-separated inclusion proof."""
    cur = _leaf(entry_sha256_hex)
    for step in proof:
        sib = bytes.fromhex(step["hash"])
        if step["side"] == "right":
            cur = _node(cur, sib)
        elif step["side"] == "left":
            cur = _node(sib, cur)
        else:
            return False
    return cur.hex() == root_hex.lower()


def classify_legacy_report(data: dict[str, Any]) -> str | None:
    """Recognise ``schema_version: 1`` reports from sibling projects by shape."""
    if data.get("schema_version") != 1:
        return None
    keys = set(data)
    if {"parameters", "summary", "scenarios"} <= keys:
        return "satoshi-dollar/stress-matrix"
    if {"leverage", "regimes"} <= keys:
        return "btcdown-inverse-token/volatility-drag"
    if {"delivery_rate", "latency_p95_s", "total_messages"} <= keys:
        return "resilientmesh-protocol/partition-sim"
    if any(k in keys for k in ("peg_series", "series", "observations")):
        return "satoshi-mirror/peg-series"
    return "schema_version-1/desconhecido"


def verify_crono_bundle(bundle: dict[str, Any], canonical) -> tuple[bool, str, dict[str, Any]]:
    """Fully verify a crono-campo evidence bundle.

    ``canonical`` is the shared canonical JSON encoder (injected to avoid a
    circular import with :mod:`cypherverify.verifier`).
    """
    payload = bundle.get("payload")
    sig_hex = bundle.get("signature")
    if not isinstance(payload, dict) or not isinstance(sig_hex, str):
        return False, "payload/signature ausentes", {}
    author = payload.get("author")
    try:
        pub = bytes.fromhex(str(author))
        sig = bytes.fromhex(sig_hex)
    except ValueError:
        return False, "author ou signature com hex inválido", {}
    if len(pub) != 32 or len(sig) != 64:
        return False, "tamanho de chave/assinatura inválido", {}
    if not _ed25519.verify(pub, CRONO_BUNDLE_DOMAIN + canonical(payload), sig):
        return False, "assinatura Ed25519 INVÁLIDA (bundle adulterado ou chave errada)", {"author": author}

    declared = bundle.get("sha256")
    if declared is not None:
        core = {k: v for k, v in bundle.items() if k != "sha256"}
        actual = hashlib.sha256(canonical(core)).hexdigest()
        if actual != str(declared).lower():
            return False, "hash do bundle DIVERGENTE", {"expected": declared, "actual": actual}

    root = payload.get("merkle_root")
    entries = payload.get("entries")
    if not isinstance(root, str) or not isinstance(entries, list) or not entries:
        return False, "merkle_root/entries ausentes", {}
    try:
        for entry in entries:
            if not verify_merkle_proof(entry["sha256"], entry["proof"], root):
                return False, f"prova Merkle inválida para {entry.get('name')}", {}
        recomputed = merkle_root_hex([e["sha256"] for e in entries])
    except (KeyError, TypeError, ValueError) as exc:
        return False, f"entrada malformada: {exc}", {}
    if recomputed != root.lower():
        return False, "raiz Merkle não corresponde ao conjunto de entradas", {"recomputed": recomputed}

    return True, f"bundle crono-campo válido ({len(entries)} evidência(s))", {
        "author": author,
        "merkle_root": root,
        "entries": len(entries),
        "captured_at": payload.get("captured_at"),
        "title": payload.get("title"),
    }


def iter_json_files(root: str | Path) -> list[Path]:
    """List ``*.json`` files under ``root`` recursively, skipping symlinks."""
    base = Path(root)
    st = os.lstat(base)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise ValueError(f"diretório inválido (ou symlink): {base}")
    found: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(base, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if not d.startswith("."))
        for name in sorted(filenames):
            if not name.endswith(".json"):
                continue
            path = Path(dirpath) / name
            if os.path.islink(path):
                continue
            found.append(path)
            if len(found) > MAX_BATCH_FILES:
                raise ValueError(f"mais de {MAX_BATCH_FILES} arquivos JSON; restrinja o diretório")
    return found
