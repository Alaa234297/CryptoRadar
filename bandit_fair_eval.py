"""Bandit with crypto, secret (B105-B107) and random (B311) tests on the 40-package corpus."""
import importlib.util, json, subprocess, sys
from collections import Counter
from pathlib import Path
from benchmark_wild_corpus import TARGET_PACKAGES, SKIP_PARTS, BANDIT_CRYPTO_TESTS

files, seen = [], set()
for pkg in TARGET_PACKAGES:
    spec = importlib.util.find_spec(pkg)
    if not spec or not spec.submodule_search_locations:
        continue
    root = Path(next(iter(spec.submodule_search_locations))).resolve()
    if root in seen:
        continue
    seen.add(root)
    files += [str(f) for f in sorted(root.rglob("*.py")) if not SKIP_PARTS & set(f.relative_to(root).parts)]

tests = BANDIT_CRYPTO_TESTS + ",B105,B106,B107,B311"
run = subprocess.run([sys.executable, "-m", "bandit", "-q", "-f", "json", "-t", tests, *files],
                     capture_output=True, text=True)
data = json.loads(run.stdout)
res = data["results"]
print("Files:", len(files), "| Errors:", len(data["errors"]), "| Findings:", len(res))
print(dict(Counter(r["test_id"] for r in res)))
with open("bandit_fair_findings.txt", "w", encoding="utf-8") as out:
    for r in res:
        out.write(f'{r["test_id"]} | {r["filename"].split("site-packages/")[-1]}:{r["line_number"]}\n')
