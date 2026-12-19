"""Command-line interface for CypherVerify."""

from __future__ import annotations

import argparse
import datetime as _dt
import json
import sys
from pathlib import Path

from . import __version__
from .verifier import (
    VerifyError,
    sha256_file,
    sign_manifest,
    verify_batch,
    verify_json_artifact,
    verify_manifest_file,
    verify_sha256,
    verify_sidecar,
)


def _print_result(result, as_json: bool) -> int:
    if as_json:
        print(json.dumps(result.to_dict(), ensure_ascii=False, indent=2))
    else:
        status = "OK" if result.ok else "FALHOU"
        print(f"[{status}] ({result.kind}) {result.summary}")
    return 0 if result.ok else 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cypherverify",
        description="Verificador universal offline para artefatos do ecossistema ScorpionCodeBr.",
    )
    parser.add_argument("--version", action="version", version=f"cypherverify {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_sha = sub.add_parser("sha256", help="Calcula ou verifica o SHA-256 de um arquivo")
    p_sha.add_argument("file", help="Caminho do arquivo")
    p_sha.add_argument("--expect", help="Hash SHA-256 esperado (64 hex)")
    p_sha.add_argument("--sidecar", help="Arquivo .sha256 contendo o hash esperado")
    p_sha.add_argument("--json", action="store_true")

    p_verify = sub.add_parser("verify", help="Verifica automaticamente um JSON assinado/envelope")
    p_verify.add_argument("artifact", help="Caminho do arquivo JSON")
    p_verify.add_argument("--base-dir", help="Diretório base para conferir arquivos de um manifesto")
    p_verify.add_argument("--json", action="store_true")

    p_sign = sub.add_parser("sign-manifest", help="Assina um manifesto de release Ed25519")
    p_sign.add_argument("--seed-hex", required=True, help="Seed privada Ed25519 (64 hex chars)")
    p_sign.add_argument("--name", required=True, help="Nome do projeto/release")
    p_sign.add_argument("--release-version", required=True, help="Versão da release")
    p_sign.add_argument("--out", required=True, help="Arquivo JSON de saída")
    p_sign.add_argument("files", nargs="+", help="Arquivos a incluir no manifesto")

    p_batch = sub.add_parser(
        "batch",
        help="Verifica todos os *.json de um diretório (juiz de conformidade do ecossistema)",
    )
    p_batch.add_argument("directory", help="Diretório com artefatos JSON")
    p_batch.add_argument("--out", help="Grava o relatório cypherverify-batch-v1 neste arquivo")
    p_batch.add_argument("--json", action="store_true", help="Imprime o relatório JSON completo")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "sha256":
            if args.sidecar:
                return _print_result(verify_sidecar(args.file, args.sidecar), args.json)
            if args.expect:
                return _print_result(verify_sha256(args.file, args.expect), args.json)
            digest = sha256_file(args.file)
            if args.json:
                print(json.dumps({"file": args.file, "sha256": digest}))
            else:
                print(f"{digest}  {args.file}")
            return 0

        if args.command == "verify":
            if args.base_dir:
                return _print_result(verify_manifest_file(args.artifact, args.base_dir), args.json)
            return _print_result(verify_json_artifact(args.artifact), args.json)

        if args.command == "sign-manifest":
            seed = bytes.fromhex(args.seed_hex.strip())
            file_map = {Path(f).name: sha256_file(f) for f in args.files}
            now = _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            manifest = sign_manifest(
                seed,
                name=args.name,
                version=args.release_version,
                files=file_map,
                created_at=now,
            )
            Path(args.out).write_text(
                json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
                encoding="utf-8",
            )
            print(f"Manifesto assinado gravado em {args.out} ({len(file_map)} arquivo(s))")
            return 0

        if args.command == "batch":
            report = verify_batch(args.directory)
            text = json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
            if args.out:
                Path(args.out).write_text(text, encoding="utf-8")
            if args.json:
                print(text, end="")
            else:
                for item in report["results"]:
                    status = "OK" if item["ok"] else "FALHOU"
                    src = f" [{item['source']}]" if item.get("source") else ""
                    print(f"[{status}] {item['file']}{src}: {item['summary']}")
                print(
                    f"Total: {report['total']} | aprovados: {report['passed']} | "
                    f"reprovados: {report['failed']} | sha256 {report['sha256']}"
                )
            return 0 if report["failed"] == 0 and report["total"] > 0 else 1
    except (VerifyError, ValueError, OSError) as exc:
        print(f"Erro: {exc}", file=sys.stderr)
        return 2
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
