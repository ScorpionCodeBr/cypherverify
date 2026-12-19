"""Interop tests: crono-campo bundles, legacy reports and batch conformance."""

from __future__ import annotations

import hashlib
import json

from cypherverify import _ed25519
from cypherverify.cli import main
from cypherverify.interop import (
    CRONO_BUNDLE_DOMAIN,
    CRONO_BUNDLE_SCHEMA,
    NODE_PREFIX,
    _leaf,
    classify_legacy_report,
    merkle_root_hex,
)
from cypherverify.verifier import _canonical_json, verify_batch, verify_json_artifact

SEED = bytes(range(32))


def _node(a: bytes, b: bytes) -> bytes:
    return hashlib.sha256(NODE_PREFIX + a + b).digest()


def _make_bundle(contents: list[bytes]) -> dict:
    """Reproduce crono-campo's seal_bundle format without importing it."""
    entries = [
        {"name": f"f{i}.bin", "sha256": hashlib.sha256(c).hexdigest(), "bytes": len(c)}
        for i, c in enumerate(contents)
    ]
    levels = [[_leaf(e["sha256"]) for e in entries]]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        levels.append(
            [_node(cur[i], cur[i + 1] if i + 1 < len(cur) else cur[i]) for i in range(0, len(cur), 2)]
        )
    for idx, entry in enumerate(entries):
        proof, j = [], idx
        for level in levels[:-1]:
            if j % 2 == 0:
                sib = level[j + 1] if j + 1 < len(level) else level[j]
                proof.append({"side": "right", "hash": sib.hex()})
            else:
                proof.append({"side": "left", "hash": level[j - 1].hex()})
            j //= 2
        entry["proof"] = proof
    payload = {
        "schema": CRONO_BUNDLE_SCHEMA,
        "title": "teste",
        "note": "",
        "captured_at": "2026-01-01T00:00:00Z",
        "author": _ed25519.public_key(SEED).hex(),
        "merkle_root": levels[-1][0].hex(),
        "entries": entries,
    }
    sig = _ed25519.sign(SEED, CRONO_BUNDLE_DOMAIN + _canonical_json(payload)).hex()
    core = {"payload": payload, "signature": sig}
    return {**core, "sha256": hashlib.sha256(_canonical_json(core)).hexdigest()}


def _hashed(data: dict) -> dict:
    return {**data, "sha256": hashlib.sha256(_canonical_json(data)).hexdigest()}


def test_crono_bundle_ok_and_tamper(tmp_path):
    bundle = _make_bundle([b"a", b"b", b"c"])
    assert bundle["payload"]["merkle_root"] == merkle_root_hex(
        [e["sha256"] for e in bundle["payload"]["entries"]]
    )
    good = tmp_path / "bundle.json"
    good.write_text(json.dumps(bundle), encoding="utf-8")
    res = verify_json_artifact(good)
    assert res.ok and res.kind == "crono-campo/bundle"
    assert res.details["entries"] == 3

    bundle["payload"]["entries"].pop()  # omitting an entry must break the signature
    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps(bundle), encoding="utf-8")
    assert not verify_json_artifact(bad).ok


def test_classify_legacy_reports():
    assert classify_legacy_report(
        {"schema_version": 1, "parameters": {}, "summary": {}, "scenarios": []}
    ) == "satoshi-dollar/stress-matrix"
    assert classify_legacy_report(
        {"schema_version": 1, "leverage": -1, "regimes": []}
    ) == "btcdown-inverse-token/volatility-drag"
    assert classify_legacy_report(
        {"schema_version": 1, "delivery_rate": "1", "latency_p95_s": 1, "total_messages": 1}
    ) == "resilientmesh-protocol/partition-sim"
    assert classify_legacy_report({"schema": "x"}) is None


def test_batch_report_is_deterministic(tmp_path, capsys):
    (tmp_path / "sub").mkdir()
    (tmp_path / "bundle.json").write_text(json.dumps(_make_bundle([b"x"])), encoding="utf-8")
    stress = _hashed({"schema_version": 1, "parameters": {}, "summary": {}, "scenarios": []})
    (tmp_path / "sub" / "stress.json").write_text(json.dumps(stress), encoding="utf-8")

    r1 = verify_batch(tmp_path)
    r2 = verify_batch(tmp_path)
    assert r1 == r2
    assert r1["total"] == 2 and r1["failed"] == 0
    sources = {r["file"]: r.get("source") for r in r1["results"]}
    assert sources["sub/stress.json"] == "satoshi-dollar/stress-matrix"
    core = {k: v for k, v in r1.items() if k != "sha256"}
    assert hashlib.sha256(_canonical_json(core)).hexdigest() == r1["sha256"]

    out = tmp_path.parent / "batch_out.json"
    assert main(["batch", str(tmp_path), "--out", str(out)]) == 0
    assert "aprovados: 2" in capsys.readouterr().out
    # the batch report itself is a verifiable artifact
    assert verify_json_artifact(out).ok

    stress["summary"] = {"insolvent": 99}  # tamper without re-hashing
    (tmp_path / "sub" / "stress.json").write_text(json.dumps(stress), encoding="utf-8")
    assert main(["batch", str(tmp_path)]) == 1
