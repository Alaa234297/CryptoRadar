"""Run Semgrep (p/python, p/secrets) on the same 40-package corpus."""
import importlib.util, json, shutil, subprocess
from collections import Counter
from pathlib import Path
from benchmark_wild_corpus import TARGET_PACKAGES, SKIP_PARTS

dest = Path("/tmp/corpus40")
shutil.rmtree(dest, ignore_errors=True)
n, seen = 0, set()
for pkg in TARGET_PACKAGES:
    spec = importlib.util.find_spec(pkg)
    if not spec or not spec.submodule_search_locations:
        continue
    root = Path(next(iter(spec.submodule_search_locations))).resolve()
    if root in seen:
        continue
    seen.add(root)
    for f in root.rglob("*.py"):
        rel = f.relative_to(root)
        if SKIP_PARTS & set(rel.parts):
            continue
        out = dest / pkg / rel
        out.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(f, out)
        n += 1
print("Files:", n)

run = subprocess.run(["/tmp/sgenv/bin/semgrep", "scan", "--config", "p/python", "--config", "p/secrets",
                      "--json", "--metrics=off", "--no-git-ignore", "."],
                     cwd=dest, capture_output=True, text=True)
if not run.stdout:
    raise SystemExit(run.stderr[-2000:])
data = json.loads(run.stdout)
WANTED = ("CWE-327", "CWE-328", "CWE-338", "CWE-798")
hits = []
for r in data["results"]:
    cwe = str(r["extra"]["metadata"].get("cwe", ""))
    if any(w in cwe for w in WANTED):
        line = (dest / r["path"]).read_text(errors="ignore").splitlines()[r["start"]["line"] - 1].strip()[:90]
        hits.append(f'{r["path"]}:{r["start"]["line"]} | {r["check_id"].split(".")[-1]} | {line}')
print("Errors:", len(data["errors"]), "| Crypto findings:", len(hits))
print(Counter(h.split(" | ")[1] for h in hits))
Path("semgrep_findings.txt").write_text("\n".join(hits) + "\n", encoding="utf-8")
