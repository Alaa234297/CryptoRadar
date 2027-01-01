"""Secret findings on AstrBot before and after CVE-2025-55449."""
import shutil, subprocess, sys
from pathlib import Path
from m1_discover.ast_engine import scan_python_source_ast as scan

for v in ("3.5.17", "3.5.18"):
    d = Path("/tmp/cve798") / v
    shutil.rmtree(d, ignore_errors=True)
    subprocess.run([sys.executable, "-m", "pip", "download", "-q", "--no-deps", "--ignore-requires-python", f"astrbot=={v}", "-d", str(d)], check=True)
    for a in list(d.iterdir()):
        shutil.unpack_archive(a, d / "src", "zip" if a.suffix == ".whl" else None)
    print("=====", v)
    for f in sorted((d / "src").rglob("*.py")):
        code = f.read_text(encoding="utf-8", errors="ignore")
        lines, rel = code.splitlines(), f.relative_to(d / "src")
        for i, line in enumerate(lines, 1):
            if "Advanced_System_for_Text" in line:
                print("KEY LINE", rel, i, line.strip()[:90])
        for x in scan(code, str(f))["findings"]:
            if x.get("cwe") == "CWE-798" and x["severity"] != "INFO":
                print("FOUND", x["severity"], rel, x["line"], lines[x["line"] - 1].strip()[:90])
