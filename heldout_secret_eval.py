"""Compare the old (83aa34c) and new CWE-798 rule on packages not used in development."""
import importlib.util, subprocess, sys
from pathlib import Path

def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod

Path("/tmp/old_engine.py").write_bytes(subprocess.check_output(["git", "show", "83aa34c:m1_discover/ast_engine.py"]))
engines = {"OLD": load("old_engine", "/tmp/old_engine.py"), "NEW": load("new_engine", "m1_discover/ast_engine.py")}

PKGS = ["botocore", "werkzeug", "fontTools", "nacl", "invoke", "cryptography", "pygments", "_pytest",
        "pip", "sqlparse", "asgiref", "itsdangerous", "markdown_it", "soupsieve", "jmespath",
        "s3transfer", "pyparsing", "bcrypt"]
SKIP = {"__pycache__", "tests", "test", "testing", "_testing"}
found, nfiles, used = {"OLD": {}, "NEW": {}}, 0, []
for pkg in PKGS:
    spec = importlib.util.find_spec(pkg)
    if not spec or not spec.submodule_search_locations:
        continue
    used.append(pkg)
    root = Path(next(iter(spec.submodule_search_locations)))
    for f in sorted(root.rglob("*.py")):
        if SKIP & set(f.relative_to(root).parts):
            continue
        code = f.read_text(encoding="utf-8", errors="ignore")
        nfiles += 1
        for label, eng in engines.items():
            for x in eng.scan_python_source_ast(code, str(f))["findings"]:
                if x.get("cwe") == "CWE-798":
                    key = (f"{pkg}/{f.relative_to(root)}", x.get("line"))
                    text = code.splitlines()[x["line"] - 1].strip()[:90] if x.get("line") else ""
                    found[label][key] = (x.get("severity"), text)

print("Packages:", len(used), "| Files:", nfiles)
for label in found:
    print(label, "CRITICAL:", sum(v[0] == "CRITICAL" for v in found[label].values()),
          "| INFO:", sum(v[0] == "INFO" for v in found[label].values()))
for key in sorted(set(found["OLD"]) | set(found["NEW"])):
    old, new = found["OLD"].get(key), found["NEW"].get(key)
    print(f"{key[0]}:{key[1]} | OLD={old[0] if old else '-'} NEW={new[0] if new else '-'} | {(new or old)[1]}")
