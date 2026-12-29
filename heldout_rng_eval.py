"""CWE-338 severity on the 18 packages not used to design the rule."""
import importlib.util
from collections import Counter
from pathlib import Path
from m1_discover.ast_engine import scan_python_source_ast

PKGS = ["botocore", "werkzeug", "fontTools", "nacl", "invoke", "cryptography", "pygments", "_pytest",
        "pip", "sqlparse", "asgiref", "itsdangerous", "markdown_it", "soupsieve", "jmespath",
        "s3transfer", "pyparsing", "bcrypt"]
SKIP = {"__pycache__", "tests", "test", "testing", "_testing"}
rows = []
for pkg in PKGS:
    spec = importlib.util.find_spec(pkg)
    if not spec or not spec.submodule_search_locations:
        continue
    root = Path(next(iter(spec.submodule_search_locations)))
    for f in sorted(root.rglob("*.py")):
        if SKIP & set(f.relative_to(root).parts):
            continue
        code = f.read_text(encoding="utf-8", errors="ignore")
        for x in scan_python_source_ast(code, str(f))["findings"]:
            if x.get("cwe") == "CWE-338":
                text = code.splitlines()[x["line"] - 1].strip()[:90]
                rows.append((x["severity"], f"{pkg}/{f.relative_to(root)}:{x['line']}", text))
print("Total:", len(rows), dict(Counter(r[0] for r in rows)))
for r in sorted(rows, reverse=True):
    print(" | ".join(r))
