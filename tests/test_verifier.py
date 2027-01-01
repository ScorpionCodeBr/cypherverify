"""Tests for CypherVerify offline verifier and CLI."""

from __future__ import annotations

import hashlib
import json
import os

import pytest

from cypherverify import _ed25519
from cypherverify.cli import main
from cypherverify.verifier import (
    COLLECTION_DOMAIN,
    COLLECTION_SCHEMA,
    VerifyError,
    _canonical_json,
    sha256_file,
    sign_manifest,
    verify_json_artifact,
    verify_manifest_file,
    verify_sha256,
    verify_sidecar,
)


def test_sha256_and_sidecar(tmp_path):
    sample = tmp_path / "app.bin"
    sample.write_bytes(b"cypherverify-ok")
    expected = hashlib.sha256(b"cypherverify-ok").hexdigest()

    assert sha256_file(sample) == expected
    assert verify_sha256(sample, expected).ok
    assert not verify_sha256(sample, "0" * 64).ok

    sidecar = tmp_path / "app.bin.sha256"
    sidecar.write_text(f"{expected}  app.bin\n", encoding="utf-8")
    assert verify_sidecar(sample, sidecar).ok


def test_symlink_is_refused(tmp_path):
    real = tmp_path / "real.bin"
    real.write_bytes(b"data")
    link = tmp_path / "link.bin"
    os.symlink(real, link)
    with pytest.raises(VerifyError):
        sha256_file(link)


def test_signed_manifest_roundtrip_and_tamper(tmp_path):
    f1 = tmp_path / "release.zip"
    f1.write_bytes(b"payload-v1")
    seed = b"\x07" * 32
    env = sign_manifest(
        seed,
        name="cypherlibrary",
        version="0.33.0",
        files={"release.zip": sha256_file(f1)},
        created_at="2026-12-19T00:00:00Z",
    )
    mf = tmp_path / "manifest.json"
    mf.write_text(json.dumps(env), encoding="utf-8")

    assert verify_json_artifact(mf).ok
    assert verify_manifest_file(mf, tmp_path).ok

    # Tamper file content
    f1.write_bytes(b"payload-tampered")
    assert not verify_manifest_file(mf, tmp_path).ok

    # Tamper manifest signature
    env["payload"]["version"] = "9.9.9"
    mf.write_text(json.dumps(env), encoding="utf-8")
    assert not verify_json_artifact(mf).ok


def test_cypherlibrary_collection_verification(tmp_path):
    seed = b"\x19" * 32
    pub = _ed25519.public_key(seed).hex()
    payload = {
        "schema": COLLECTION_SCHEMA,
        "title": "Clássicos",
        "description": "",
        "language": "pt",
        "created_at": "2026-12-19T00:00:00Z",
        "curator": pub,
        "items": [{"work_id": "cl1-aaaa", "title": "Dom Casmurro"}],
    }
    sig = _ed25519.sign(seed, COLLECTION_DOMAIN + _canonical_json(payload)).hex()
    path = tmp_path / "classicos.collection.json"
    path.write_text(json.dumps({"payload": payload, "signature": sig}), encoding="utf-8")

    res = verify_json_artifact(path)
    assert res.ok
    assert res.kind == "collection"


def test_self_hashed_envelope_and_cli(tmp_path):
    base = {"schema": "demo-v1", "value": 42}
    digest = hashlib.sha256(_canonical_json(base)).hexdigest()
    env = {**base, "sha256": digest}
    path = tmp_path / "env.json"
    path.write_text(json.dumps(env), encoding="utf-8")

    assert verify_json_artifact(path).ok
    assert main(["verify", str(path)]) == 0
    assert main(["sha256", str(path), "--expect", sha256_file(path)]) == 0


def test_ed25519_edge_cases():
    seed = bytes(32)
    pub = _ed25519.public_key(seed)
    msg = b"hello"
    sig = _ed25519.sign(seed, msg)

    # Invalid lengths
    assert not _ed25519.verify(pub[:-1], msg, sig)
    assert not _ed25519.verify(pub, msg, sig[:-1])

    # S >= L
    bad_sig = sig[:32] + (2**252 + 10).to_bytes(32, "little")
    assert not _ed25519.verify(pub, msg, bad_sig)

    # Small order public key or R
    # Identity point encoded is small order
    small_pub = (0).to_bytes(32, "little")
    assert not _ed25519.verify(small_pub, msg, sig)

    # Non-canonical point encoding (y >= Q)
    q_val = 2**255 - 19
    non_canonical_pub = q_val.to_bytes(32, "little")
    assert not _ed25519.verify(non_canonical_pub, msg, sig)
