import json
import sys
from pathlib import Path
from m6_ui.v2_extensions import analyze_source_ast

def export_path_to_sarif(target_path: str, out_file: str = "cryptoradar_results.sarif"):
    p = Path(target_path)
    files = [p] if p.is_file() else [f for f in p.rglob("*.py") if "venv" not in f.parts]
    all_results = []

    for f in files:
        res = analyze_source_ast(f.read_text(encoding="utf-8", errors="ignore"), str(f))
        if "sarif" in res:
            all_results.extend(res["sarif"]["runs"][0]["results"])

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
    if any(r["level"] == "error" for r in all_results):
        sys.exit(1)  # يفشل الـ CI/CD إذا وُجدت ثغرات حرجة أو عالية

if __name__ == "__main__":
    target = sys.argv[1] if len(sys.argv) > 1 else "samples/"
    export_path_to_sarif(target)
