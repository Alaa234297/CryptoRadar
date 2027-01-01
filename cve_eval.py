"""CWE-338 findings on vulnerable vs fixed releases."""
import shutil, subprocess, sys
from pathlib import Path
from m1_discover.ast_engine import scan_python_source_ast as scan

for spec in ("passeo==1.0.4", "passeo==1.0.5", "wsgidav==4.3.5", "wsgidav==4.4.0"):
    d = Path("/tmp/cve") / spec.replace("==", "-")
    shutil.rmtree(d, ignore_errors=True)
    subprocess.run([sys.executable, "-m", "pip", "download", "-q", "--no-deps", spec, "-d", str(d)], check=True)
    for a in list(d.iterdir()):
        shutil.unpack_archive(a, d / "src", "zip" if a.suffix == ".whl" else None)
    print("=====", spec)
    for f in sorted((d / "src").rglob("*.py")):
        code = f.read_text(encoding="utf-8", errors="ignore")
        for x in scan(code, str(f))["findings"]:
            if x.get("cwe") == "CWE-338":
                print(x["severity"], f.relative_to(d / "src"), x["line"], code.splitlines()[x["line"] - 1].strip()[:80])
