import argparse
import json
import sys
from pathlib import Path
from m6_ui.v2_extensions import analyze_source_ast

SKIP_DIRS = {"venv", ".venv", ".git", "__pycache__", ".pytest_cache"}


def export_path_to_sarif(
    target_path: str,
    out_file: str = "cryptoradar_results.sarif",
    fail_on_error: bool = True,
):
    p = Path(target_path)
    files = (
        [p]
        if p.is_file()
        else [f for f in p.rglob("*.py") if not any(part in SKIP_DIRS for part in f.parts)]
    )
    all_results = []

    for f in files:
        res = analyze_source_ast(f.read_text(encoding="utf-8", errors="ignore"), str(f), save=False)
        if isinstance(res, dict) and "sarif" in res:
            runs = res["sarif"].get("runs", [])
            if runs:
                all_results.extend(runs[0].get("results", []))

    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "CryptoRadar", "version": "2.0.0"}},
            "results": all_results,
        }],
    }
    Path(out_file).write_text(json.dumps(sarif_doc, indent=2, ensure_ascii=False), encoding="utf-8")
    print(f"[+] Exported {len(all_results)} findings to {out_file}")
    if fail_on_error and any(r.get("level") == "error" for r in all_results):
        sys.exit(1)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="CryptoRadar M1 AST SARIF Exporter")
    parser.add_argument("target", nargs="?", default="samples/", help="File or directory to scan")
    parser.add_argument("--out", default="cryptoradar_results.sarif", help="Output SARIF file path")
    parser.add_argument("--no-fail", action="store_true", help="Always exit 0 after exporting SARIF (report-only mode)")
    args = parser.parse_args()
    export_path_to_sarif(args.target, out_file=args.out, fail_on_error=not args.no_fail)
