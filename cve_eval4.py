"""CWE-338 on Langflow (GHSA-jxw3-mjmx-3pqm), before and after the fix commit."""
import subprocess
from m1_discover.ast_engine import scan_python_source_ast as scan

PATH = "src/backend/base/langflow/services/auth/utils.py"
for label, rev in (("vulnerable", "094694d3f2^"), ("fixed", "094694d3f2")):
    code = subprocess.run(["git", "-C", "/tmp/langflow", "show", f"{rev}:{PATH}"],
                          capture_output=True, text=True, check=True).stdout
    lines = code.splitlines()
    print("=====", label)
    for i, line in enumerate(lines, 1):
        if "random." in line:
            print("  code", i, line.strip())
    for x in scan(code, PATH)["findings"]:
        if x.get("cwe") == "CWE-338":
            print("FOUND", x["severity"], x["line"], lines[x["line"] - 1].strip())
