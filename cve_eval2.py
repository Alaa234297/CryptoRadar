"""Hash and secret findings on vulnerable vs fixed releases."""
import shutil, subprocess, sys
from pathlib import Path
from m1_discover.ast_engine import scan_python_source_ast as scan

for spec in ("enrocrypt==1.1.3", "enrocrypt==1.1.4", "openssl_encrypt<1.4.0", "openssl_encrypt==1.4.0"):
    d = Path("/tmp/cve2") / spec.replace("==", "-").replace("<", "-lt-")
    shutil.rmtree(d, ignore_errors=True)
    r = subprocess.run([sys.executable, "-m", "pip", "download", "-q", "--no-deps", spec, "-d", str(d)])
    print("=====", spec)
    if r.returncode:
        print("DOWNLOAD FAILED")
        continue
    for a in list(d.iterdir()):
        print("file:", a.name)
        shutil.unpack_archive(a, d / "src", "zip" if a.suffix == ".whl" else None)
    for f in sorted((d / "src").rglob("*.py")):
        code = f.read_text(encoding="utf-8", errors="ignore")
        rel = str(f.relative_to(d / "src"))
        for x in scan(code, str(f))["findings"]:
            keep = "hashing" in rel if "enrocrypt" in spec else "telemetry" in rel
            if keep and x.get("cwe") in ("CWE-327", "CWE-328", "CWE-798", "CWE-916"):
                print(x["severity"], x.get("cwe"), rel, x["line"], code.splitlines()[x["line"] - 1].strip()[:80])
