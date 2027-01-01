"""Hostile JSON inputs must be rejected cleanly, never crash the verifier.

Regression tests for the 2027-01-01 continuous-improvement round: deeply
nested JSON made ``json.loads`` raise ``RecursionError`` (a ``RuntimeError``,
not a ``ValueError``), which escaped every handler and crashed the CLI with
a traceback, including aborting a whole ``verify_batch`` run. Malformed JSON
passed to ``verify_manifest_file`` likewise propagated a raw decode error.
"""

from __future__ import annotations

import pytest

from cypherverify.cli import main as cli_main
from cypherverify.verifier import (
    VerifyError,
    verify_batch,
    verify_json_artifact,
    verify_manifest_file,
)

DEEP_JSON = "[" * 200_000 + "]" * 200_000


def test_deep_nesting_verify_json_artifact_raises_verify_error(tmp_path):
    target = tmp_path / "deep.json"
    target.write_text(DEEP_JSON, encoding="utf-8")
    with pytest.raises(VerifyError):
        verify_json_artifact(target)


def test_deep_nesting_verify_manifest_file_raises_verify_error(tmp_path):
    target = tmp_path / "deep.json"
    target.write_text(DEEP_JSON, encoding="utf-8")
    with pytest.raises(VerifyError):
        verify_manifest_file(target)


def test_malformed_json_verify_manifest_file_raises_verify_error(tmp_path):
    target = tmp_path / "bad.json"
    target.write_text("{not json", encoding="utf-8")
    with pytest.raises(VerifyError):
        verify_manifest_file(target)


def test_non_object_root_verify_manifest_file_fails_cleanly(tmp_path):
    target = tmp_path / "list.json"
    target.write_text("[1, 2, 3]", encoding="utf-8")
    result = verify_manifest_file(target)
    assert not result.ok


def test_deep_nesting_does_not_abort_batch(tmp_path):
    (tmp_path / "deep.json").write_text(DEEP_JSON, encoding="utf-8")
    report = verify_batch(tmp_path)
    assert report["total"] == 1
    assert report["failed"] == 1
    assert report["results"][0]["ok"] is False


def test_deep_nesting_cli_returns_error_code_without_traceback(tmp_path, capsys):
    target = tmp_path / "deep.json"
    target.write_text(DEEP_JSON, encoding="utf-8")
    code = cli_main(["verify", str(target)])
    assert code == 2
    captured = capsys.readouterr()
    assert "Traceback" not in captured.err
    assert "Traceback" not in captured.out
