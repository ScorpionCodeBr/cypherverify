"""Core offline verification routines for the ScorpionCodeBr ecosystem.

Supports:
- SHA-256 file digest checking and ``.sha256`` sidecar files.
- Signed CypherLibrary thematic collections (``cypherlibrary-collection-v1``).
- Signed generic release manifests (``cypherverify-manifest-v1``) with
  Ed25519 signature verification over canonical JSON.
- Integrity inspection of JSON audit/evidence envelopes (BankProof,
  Forensic Email, or any JSON declaring a SHA-256 hash map).
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from . import _ed25519, interop

COLLECTION_SCHEMA = "cypherlibrary-collection-v1"
COLLECTION_DOMAIN = b"cypherlibrary-collection-v1\n"

MANIFEST_SCHEMA = "cypherverify-manifest-v1"
MANIFEST_DOMAIN = b"cypherverify-manifest-v1\n"

MAX_JSON_BYTES = 10 * 1024 * 1024


class VerifyError(ValueError):
    """Raised when an artifact cannot be safely read or parsed."""


@dataclass(frozen=True)
class VerifyResult:
    """Structured outcome returned by every verifier."""

    ok: bool
    kind: str
    summary: str
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "kind": self.kind,
            "summary": self.summary,
            "details": self.details,
        }


def _canonical_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(
        payload,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def _check_regular_file(path: Path, *, max_bytes: int | None = None) -> int:
    try:
        st = os.lstat(path)
    except OSError as exc:
        raise VerifyError(f"não foi possível acessar {path}: {exc}") from exc
    if stat.S_ISLNK(st.st_mode):
        raise VerifyError(f"symlink recusado por segurança: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise VerifyError(f"caminho não é um arquivo regular: {path}")
    if max_bytes is not None and st.st_size > max_bytes:
        raise VerifyError(f"arquivo excede limite de {max_bytes} bytes: {path}")
    return st.st_size


def _load_json_file(target: Path) -> Any:
    """Parse a JSON artifact file, converting every parse failure to VerifyError.

    Deeply nested JSON makes ``json.loads`` raise ``RecursionError`` (a
    ``RuntimeError``, not a ``ValueError``); hostile artifacts must be
    rejected with a clean error, never an uncaught traceback.
    """
    try:
        return json.loads(target.read_text(encoding="utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError) as exc:
        raise VerifyError(f"JSON inválido em {target}: {exc}") from exc


def sha256_file(path: str | Path) -> str:
    """Compute SHA-256 hex digest of a regular file (refuses symlinks)."""
    target = Path(path)
    _check_regular_file(target)
    digest = hashlib.sha256()
    with target.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_sha256_sidecar(text: str) -> str:
    """Extract a 64-hex SHA-256 digest from standard sha256sum sidecar text."""
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        token = stripped.split()[0].lower()
        if len(token) == 64:
            try:
                bytes.fromhex(token)
            except ValueError:
                continue
            return token
    raise VerifyError("nenhum hash SHA-256 válido encontrado no arquivo sidecar")


def verify_sha256(file_path: str | Path, expected: str) -> VerifyResult:
    """Verify a file against an expected SHA-256 hex digest."""
    expected_norm = expected.strip().lower()
    if len(expected_norm) != 64:
        return VerifyResult(False, "sha256", "hash esperado deve ter 64 chars hex", {})
    actual = sha256_file(file_path)
    ok = actual == expected_norm
    return VerifyResult(
        ok=ok,
        kind="sha256",
        summary="SHA-256 conferido" if ok else "SHA-256 DIVERGENTE",
        details={"file": str(file_path), "expected": expected_norm, "actual": actual},
    )


def verify_sidecar(file_path: str | Path, sidecar_path: str | Path) -> VerifyResult:
    """Verify a file against a ``.sha256`` sidecar file."""
    sc = Path(sidecar_path)
    _check_regular_file(sc, max_bytes=65536)
    expected = parse_sha256_sidecar(sc.read_text(encoding="utf-8"))
    return verify_sha256(file_path, expected)


def _pseudonym(pubkey_hex: str) -> str:
    digest = hashlib.sha256(bytes.fromhex(pubkey_hex)).hexdigest()
    return f"curator-{digest[:12]}"


def _verify_ed25519_envelope(
    envelope: dict[str, Any],
    *,
    kind: str,
    domain: bytes,
    pubkey_field: str,
) -> VerifyResult:
    payload = envelope.get("payload")
    sig_hex = envelope.get("signature")
    if not isinstance(payload, dict):
        return VerifyResult(False, kind, "payload ausente ou inválido", {})
    pubkey_hex = payload.get(pubkey_field)
    if not isinstance(pubkey_hex, str) or len(pubkey_hex) != 64:
        return VerifyResult(False, kind, f"campo {pubkey_field} inválido (esperado 64 hex)", {})
    if not isinstance(sig_hex, str) or len(sig_hex) != 128:
        return VerifyResult(False, kind, "signature inválida (esperado 128 hex)", {})
    try:
        pubkey = bytes.fromhex(pubkey_hex)
        sig = bytes.fromhex(sig_hex)
    except ValueError:
        return VerifyResult(False, kind, "chave pública ou assinatura com hex inválido", {})

    message = domain + _canonical_json(payload)
    valid = _ed25519.verify(pubkey, message, sig)
    if not valid:
        return VerifyResult(
            False,
            kind,
            "assinatura Ed25519 INVÁLIDA (arquivo adulterado ou chave errada)",
            {"pubkey": pubkey_hex.lower()},
        )

    expected_pseudo = _pseudonym(pubkey_hex)
    declared_pseudo = envelope.get("pseudonym")
    if declared_pseudo is not None and declared_pseudo != expected_pseudo:
        return VerifyResult(
            False,
            kind,
            "pseudônimo não corresponde à chave pública",
            {"expected": expected_pseudo, "declared": declared_pseudo},
        )

    return VerifyResult(
        True,
        kind,
        f"assinatura Ed25519 válida ({expected_pseudo})",
        {
            "pubkey": pubkey_hex.lower(),
            "pseudonym": expected_pseudo,
            "schema": payload.get("schema"),
            "title": payload.get("title"),
            "items": len(payload.get("items", [])) if isinstance(payload.get("items"), list) else None,
        },
    )


def sign_manifest(
    seed: bytes,
    *,
    name: str,
    version: str,
    files: dict[str, str],
    created_at: str,
) -> dict[str, Any]:
    """Build and sign a ``cypherverify-manifest-v1`` release envelope."""
    if len(seed) != 32:
        raise VerifyError("seed Ed25519 deve ter exatamente 32 bytes")
    pubkey_hex = _ed25519.public_key(seed).hex()
    payload: dict[str, Any] = {
        "schema": MANIFEST_SCHEMA,
        "name": name,
        "version": version,
        "created_at": created_at,
        "signer": pubkey_hex,
        "files": dict(sorted(files.items())),
    }
    sig = _ed25519.sign(seed, MANIFEST_DOMAIN + _canonical_json(payload)).hex()
    return {
        "payload": payload,
        "pseudonym": _pseudonym(pubkey_hex),
        "signature": sig,
    }


def verify_manifest_file(manifest_path: str | Path, base_dir: str | Path | None = None) -> VerifyResult:
    """Verify a signed release manifest and optionally check every listed file."""
    target = Path(manifest_path)
    _check_regular_file(target, max_bytes=MAX_JSON_BYTES)
    envelope = _load_json_file(target)
    if not isinstance(envelope, dict):
        return VerifyResult(False, "manifest", "conteúdo JSON raiz deve ser um objeto", {})
    sig_result = _verify_ed25519_envelope(
        envelope,
        kind="manifest",
        domain=MANIFEST_DOMAIN,
        pubkey_field="signer",
    )
    if not sig_result.ok:
        return sig_result

    root = Path(base_dir) if base_dir is not None else target.parent
    files = envelope["payload"].get("files", {})
    if not isinstance(files, dict):
        return VerifyResult(False, "manifest", "campo files deve ser um objeto", {})

    checked: dict[str, str] = {}
    mismatches: list[dict[str, str]] = []
    if base_dir is not None:
        for rel_name, expected_hash in files.items():
            file_path = (root / rel_name).resolve()
            try:
                file_path.relative_to(root.resolve())
            except ValueError:
                return VerifyResult(
                    False,
                    "manifest",
                    f"caminho inválido fora do diretório base: {rel_name}",
                    {},
                )
            if not file_path.exists():
                mismatches.append({"file": rel_name, "error": "ausente"})
                continue
            actual = sha256_file(file_path)
            if actual != str(expected_hash).lower():
                mismatches.append({"file": rel_name, "expected": str(expected_hash), "actual": actual})
            else:
                checked[rel_name] = actual

    if mismatches:
        return VerifyResult(
            False,
            "manifest",
            f"assinatura válida, mas {len(mismatches)} arquivo(s) divergiram",
            {"mismatches": mismatches, "checked": len(checked), "signer": sig_result.details["pubkey"]},
        )

    return VerifyResult(
        True,
        "manifest",
        f"manifesto Ed25519 válido ({len(files)} arquivo(s) declarados)",
        {**sig_result.details, "files": len(files), "checked": len(checked)},
    )


def verify_json_artifact(path: str | Path) -> VerifyResult:
    """Auto-detect and verify a JSON artifact (collection, manifest, or hash envelope)."""
    target = Path(path)
    _check_regular_file(target, max_bytes=MAX_JSON_BYTES)
    data = _load_json_file(target)

    if not isinstance(data, dict):
        return VerifyResult(False, "json", "conteúdo JSON raiz deve ser um objeto", {})

    payload = data.get("payload")
    schema = payload.get("schema") if isinstance(payload, dict) else data.get("schema")

    if schema == COLLECTION_SCHEMA:
        return _verify_ed25519_envelope(
            data,
            kind="collection",
            domain=COLLECTION_DOMAIN,
            pubkey_field="curator",
        )
    if schema == MANIFEST_SCHEMA:
        return _verify_ed25519_envelope(
            data,
            kind="manifest",
            domain=MANIFEST_DOMAIN,
            pubkey_field="signer",
        )
    if schema == interop.CRONO_BUNDLE_SCHEMA:
        ok, summary, details = interop.verify_crono_bundle(data, _canonical_json)
        return VerifyResult(ok, "crono-campo/bundle", summary, details)

    # Generic self-hashed JSON envelope (e.g., BankProof / report payloads)
    declared_hash = data.get("sha256")
    if isinstance(declared_hash, str) and len(declared_hash) == 64:
        copy = {k: v for k, v in data.items() if k != "sha256"}
        actual = hashlib.sha256(_canonical_json(copy)).hexdigest()
        ok = actual == declared_hash.lower()
        source = interop.KNOWN_HASHED_SCHEMAS.get(str(schema)) or interop.classify_legacy_report(data)
        return VerifyResult(
            ok,
            "envelope-sha256",
            "hash interno SHA-256 válido" if ok else "hash interno SHA-256 DIVERGENTE",
            {"expected": declared_hash.lower(), "actual": actual, "schema": schema, "source": source},
        )

    return VerifyResult(
        False,
        "unknown-json",
        "formato JSON não reconhecido para verificação criptográfica automática",
        {"schema": schema, "keys": sorted(data.keys())[:12]},
    )


def verify_batch(root: str | Path) -> dict[str, Any]:
    """Verify every ``*.json`` under ``root`` and return a self-hashed conformance report.

    The report (schema ``cypherverify-batch-v1``) is deterministic: files are
    sorted, paths are relative and no timestamp is embedded, so two auditors
    running it over the same tree obtain the same ``sha256``.
    """
    base = Path(root)
    results: list[dict[str, Any]] = []
    for path in interop.iter_json_files(base):
        rel = path.relative_to(base).as_posix()
        try:
            res = verify_json_artifact(path)
            entry = {"file": rel, "ok": res.ok, "kind": res.kind, "summary": res.summary}
            source = res.details.get("source") or res.details.get("schema")
            if source:
                entry["source"] = source
        except VerifyError as exc:
            entry = {"file": rel, "ok": False, "kind": "error", "summary": str(exc)}
        results.append(entry)
    core: dict[str, Any] = {
        "schema": interop.BATCH_SCHEMA,
        "total": len(results),
        "passed": sum(1 for r in results if r["ok"]),
        "failed": sum(1 for r in results if not r["ok"]),
        "results": results,
    }
    core["sha256"] = hashlib.sha256(_canonical_json(core)).hexdigest()
    return core
