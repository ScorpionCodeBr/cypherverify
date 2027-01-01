"""Exit-code contract of the shipped entry points.

Regression test for the 0.2.0 defect: the release .pyz was built with
`python -m zipapp -m "cypherverify.cli:main"`, whose generated
`__main__.py` discards main()'s return value — a failed verification
printed FALHOU but exited 0, so any script or CI step trusting the
exit status accepted a tampered binary as verified. The zipapp is now
built from packaging/__main__.py, which sys.exit()s with the CLI's
return value; this test rebuilds the zipapp exactly like the release
workflow and pins both exit codes.
"""

import hashlib
import shutil
import subprocess
import sys
import zipapp
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _run(*argv: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, *argv],
        capture_output=True,
        text=True,
        timeout=120,
    )


def _build_pyz(tmp_path: Path) -> Path:
    stage = tmp_path / "stage"
    shutil.copytree(
        REPO / "cypherverify",
        stage / "cypherverify",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    shutil.copy(REPO / "packaging" / "__main__.py", stage / "__main__.py")
    pyz = tmp_path / "cypherverify-test.pyz"
    zipapp.create_archive(stage, pyz, interpreter="/usr/bin/env python3")
    return pyz


def test_zipapp_exit_codes(tmp_path):
    pyz = _build_pyz(tmp_path)
    digest = hashlib.sha256(pyz.read_bytes()).hexdigest()
    sidecar = tmp_path / "cypherverify-test.pyz.sha256"
    sidecar.write_text(f"{digest}  {pyz.name}\n", encoding="utf-8")

    version = _run(str(pyz), "--version")
    assert version.returncode == 0
    assert "cypherverify" in version.stdout

    good = _run(str(pyz), "sha256", str(pyz), "--sidecar", str(sidecar))
    assert good.returncode == 0, good.stdout + good.stderr

    tampered = tmp_path / "tampered.pyz"
    tampered.write_bytes(pyz.read_bytes() + b"X")
    bad = _run(str(pyz), "sha256", str(tampered), "--sidecar", str(sidecar))
    assert bad.returncode != 0, "tampered file must not exit 0"
    assert "FALHOU" in bad.stdout


def test_python_dash_m_cypherverify():
    proc = subprocess.run(
        [sys.executable, "-m", "cypherverify", "--version"],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "cypherverify" in proc.stdout
