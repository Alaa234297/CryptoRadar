#!/usr/bin/env python3
"""CryptoRadar Unified Command-Line Interface (Single Entry Point)."""
import argparse
import subprocess
import sys


def main():
    parser = argparse.ArgumentParser(
        prog="cryptoradar",
        description="CryptoRadar — Unified PQC Discovery, Cryptanalysis, Remediation & Audit CLI",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_scan = sub.add_parser("scan", help="Run AST/Lexical scanner and export SARIF 2.1.0")
    p_scan.add_argument("target", help="File or directory to scan")
    p_scan.add_argument("--sarif", default="reports/cryptoradar.sarif", help="SARIF output path")

    p_rem = sub.add_parser("remediate", help="Run AST-assisted PQC code patcher")
    p_rem.add_argument("target", help="Python file or directory to remediate")
    p_rem.add_argument("--apply", action="store_true", help="Apply patches to disk (creates .bak)")

    sub.add_parser("benchmark", help="Run M2 cryptanalysis (75 keys) + M1 static detection (30 samples)")

    p_srv = sub.add_parser("serve", help="Start the CryptoRadar Web Dashboard & 3D PQC Arena")
    p_srv.add_argument("--port", default="8000", help="Server port (default: 8000)")

    args = parser.parse_args()
    if args.command == "scan":
        raise SystemExit(subprocess.call([sys.executable, "scanner_cli.py", args.target, "--sarif", args.sarif]))
    elif args.command == "remediate":
        cmd = [sys.executable, "auto_remediate.py", args.target] + (["--apply"] if args.apply else [])
        raise SystemExit(subprocess.call(cmd))
    elif args.command == "benchmark":
        raise SystemExit(subprocess.call([sys.executable, "benchmark_eval.py"]))
    elif args.command == "serve":
        raise SystemExit(subprocess.call([sys.executable, "-m", "uvicorn", "m6_ui.app:app", "--host", "0.0.0.0", "--port", args.port]))


if __name__ == "__main__":
    main()
