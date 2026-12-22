#!/usr/bin/env python3
"""
In-the-Wild Open-Source Corpus Benchmark: CryptoRadar M1 (Unified AST Core) vs Bandit.
Scans unmodified production source files of real open-source Python packages installed in
the active environment to evaluate crash resilience, throughput (amortized single-process),
and real-world false positive rate (Wild FPR).
"""
import importlib.util
import json
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List

from m1_discover.ast_engine import scan_python_source_ast

TARGET_PACKAGES = [
    "fastapi",
    "starlette",
    "pydantic",
    "uvicorn",
    "httpx",
    "httpcore",
    "requests",
    "urllib3",
    "anyio",
    "h11",
    "click",
    "packaging",
    "idna",
    "certifi",
    "charset_normalizer",
    "pluggy",
    "iniconfig",
    "jinja2",
    "markupsafe",
    "flask",
    "sqlalchemy",
    "django",
    "pandas",
    "numpy",
    "yaml",
    "rich",
    "attr",
    "PIL",
    "pytest_asyncio",
    "boto3",
    "paramiko",
    "typer",
    "marshmallow",
    "tenacity",
    "cachetools",
    "more_itertools",
    "toolz",
    "networkx",
    "matplotlib",
    "bs4",
]

BANDIT_CRYPTO_TESTS = "B303,B304,B305,B324,B413,B501,B502,B503,B504,B505,B506,B507,B508,B509"
SKIP_PARTS = {"__pycache__", "tests", "test", "testing", "_testing"}


def collect_corpus() -> tuple[List[Dict[str, Any]], List[Path]]:
    pkg_meta: List[Dict[str, Any]] = []
    files: List[Path] = []
    seen_roots = set()

    for pkg in TARGET_PACKAGES:
        spec = importlib.util.find_spec(pkg)
        if not spec or not spec.submodule_search_locations:
            continue
        root = Path(next(iter(spec.submodule_search_locations))).resolve()
        if root in seen_roots or not root.exists():
            continue
        seen_roots.add(root)
        pkg_files = [
            f for f in sorted(root.rglob("*.py"))
            if not any(part in SKIP_PARTS for part in f.relative_to(root).parts)
        ]
        if pkg_files:
            pkg_meta.append({"package": pkg, "files": len(pkg_files)})
            files.extend(pkg_files)

    return pkg_meta, files


def run_cryptoradar(files: List[Path]) -> Dict[str, Any]:
    t0 = time.perf_counter()
    total_loc = 0
    crashes = 0
    syntax_errors = 0
    findings_detail: List[Dict[str, Any]] = []

    for f in files:
        src = f.read_text(encoding="utf-8", errors="ignore")
        lines = src.splitlines()
        total_loc += len(lines)
        try:
            res = scan_python_source_ast(src, str(f))
        except Exception as exc:
            crashes += 1
            findings_detail.append({"file": str(f), "error": repr(exc)})
            continue
        if "error" in res:
            syntax_errors += 1
            continue
        for item in res.get("findings", []):
            ln = int(item.get("line", 1))
            snippet = lines[ln - 1].strip() if 0 < ln <= len(lines) else ""
            # Shorten path to package-relative form for clean reporting
            parts = f.parts
            rel = "/".join(parts[parts.index("site-packages") + 1 :]) if "site-packages" in parts else f.name
            findings_detail.append({
                "file": rel,
                "line": ln,
                "cwe": item.get("cwe", ""),
                "severity": item.get("severity", ""),
                "description": item.get("description", ""),
                "snippet": snippet[:140],
            })

    elapsed = time.perf_counter() - t0
    return {
        "files_scanned": len(files),
        "total_loc": total_loc,
        "elapsed_sec": round(elapsed, 4),
        "loc_per_sec": round(total_loc / elapsed, 1) if elapsed > 0 else 0.0,
        "crashes": crashes,
        "syntax_errors": syntax_errors,
        "findings_count": len(findings_detail),
        "findings_per_kloc": round((len(findings_detail) * 1000.0) / total_loc, 4) if total_loc else 0.0,
        "by_cwe": dict(Counter(x.get("cwe", "ERR") for x in findings_detail)),
        "by_severity": dict(Counter(x.get("severity", "UNKNOWN") for x in findings_detail)),
        "actionable_findings_count": sum(1 for x in findings_detail if x.get("severity") != "INFO"),
        "findings": findings_detail,
    }


def run_bandit_single_process(files: List[Path]) -> Dict[str, Any]:
    if not files:
        return {"available": False}
    cmd = [sys.executable, "-m", "bandit", "-f", "json", "-q", "-t", BANDIT_CRYPTO_TESTS] + [str(f) for f in files]
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    elapsed = time.perf_counter() - t0
    if proc.returncode not in (0, 1):
        return {"available": False, "error": (proc.stderr or proc.stdout)[:240]}
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        return {"available": False, "error": "Invalid Bandit JSON output"}
    results = data.get("results", [])
    by_test = dict(Counter(r.get("test_id", "UNKNOWN") for r in results))
    sample_hits = []
    for r in results[:15]:
        fp = Path(r.get("filename", ""))
        parts = fp.parts
        rel = "/".join(parts[parts.index("site-packages") + 1 :]) if "site-packages" in parts else fp.name
        sample_hits.append({
            "file": rel,
            "line": r.get("line_number"),
            "test_id": r.get("test_id"),
            "text": r.get("issue_text", "")[:120],
        })
    return {
        "available": True,
        "elapsed_sec": round(elapsed, 4),
        "findings_count": len(results),
        "by_test_id": by_test,
        "sample_findings": sample_hits,
    }


def main() -> None:
    pkg_meta, files = collect_corpus()
    cr = run_cryptoradar(files)
    bd = run_bandit_single_process(files)

    report = {
        "corpus_summary": {
            "packages_count": len(pkg_meta),
            "packages": pkg_meta,
            "total_files": len(files),
            "total_loc": cr["total_loc"],
        },
        "cryptoradar_m1": cr,
        "bandit_crypto_single_process": bd,
    }
    Path("benchmark_wild_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

    print("=== IN-THE-WILD OPEN-SOURCE CORPUS BENCHMARK ===")
    print(f"Packages: {len(pkg_meta)} | Files: {len(files)} | Total LOC: {cr['total_loc']:,}")
    print(f"CryptoRadar M1 : {cr['elapsed_sec']}s ({cr['loc_per_sec']:,.0f} LOC/s) | Crashes: {cr['crashes']} | Total Findings: {cr['findings_count']} | Actionable (non-INFO): {cr['actionable_findings_count']} ({cr['findings_per_kloc']} / kLOC) | CWEs: {cr['by_cwe']} | Severity: {cr['by_severity']}")
    if bd.get("available"):
        kloc = (bd["findings_count"] * 1000.0) / cr["total_loc"] if cr["total_loc"] else 0.0
        print(f"Bandit (1-proc): {bd['elapsed_sec']}s | Findings: {bd['findings_count']} ({kloc:.4f} / kLOC) | Tests: {bd['by_test_id']}")
    else:
        print(f"Bandit status  : {bd}")

    print("\n--- All CryptoRadar M1 Findings in Wild Corpus ---")
    if not cr["findings"]:
        print("  (0 findings)")
    for idx, f in enumerate(cr["findings"], 1):
        print(f"  {idx:2d}. [{f['cwe']}] {f['file']}:{f['line']} -> {f['snippet']}")

    if bd.get("available") and bd.get("sample_findings"):
        print("\n--- Sample Bandit Findings in Wild Corpus (first 15) ---")
        for idx, b in enumerate(bd["sample_findings"], 1):
            print(f"  {idx:2d}. [{b['test_id']}] {b['file']}:{b['line']} -> {b['text']}")


if __name__ == "__main__":
    main()
