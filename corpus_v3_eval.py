"""Severity counts of the current engine on the 40 development packages and 18 others."""
import importlib.util
from collections import Counter
from pathlib import Path
from benchmark_wild_corpus import TARGET_PACKAGES, SKIP_PARTS
from heldout_rng_eval_pkgs import PKGS
from m1_discover.ast_engine import scan_python_source_ast

for label, pkgs in (("40 packages", TARGET_PACKAGES), ("18 packages", PKGS)):
    count, secrets_found, seen = Counter(), [], set()
    for pkg in pkgs:
        spec = importlib.util.find_spec(pkg)
        if not spec or not spec.submodule_search_locations:
            continue
        root = Path(next(iter(spec.submodule_search_locations))).resolve()
        if root in seen:
            continue
        seen.add(root)
        for f in sorted(root.rglob("*.py")):
            if SKIP_PARTS & set(f.relative_to(root).parts):
                continue
            code = f.read_text(encoding="utf-8", errors="ignore")
            for x in scan_python_source_ast(code, str(f))["findings"]:
                count[(x.get("cwe"), x["severity"])] += 1
                if x.get("cwe") == "CWE-798" and x["severity"] == "CRITICAL":
                    text = code.splitlines()[x["line"] - 1].strip()[:80]
                    secrets_found.append(f"{pkg}/{f.relative_to(root)}:{x['line']} | {text}")
    print(f"=== {label} | above INFO: {sum(v for k, v in count.items() if k[1] != 'INFO')}")
    for k, v in sorted(count.items()):
        print(k, v)
    print("\n".join(secrets_found))
