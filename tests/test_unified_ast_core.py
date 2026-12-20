import subprocess
import sys
from pathlib import Path

from scanner_cli import scan_repository


def test_m1_ast_engine_has_zero_fastapi_dependency():
    code = (
        "import sys; "
        "from m1_discover.ast_engine import scan_python_source_ast; "
        "assert 'fastapi' not in sys.modules; "
        "r = scan_python_source_ast('import hashlib as h\\nh.md5(b\"x\")'); "
        "assert len(r['findings']) == 1"
    )
    proc = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_scanner_cli_catches_obfuscated_getattr_via_unified_engine(tmp_path: Path):
    sample = tmp_path / "obf.py"
    sample.write_text('import hashlib\nfn = getattr(hashlib, "m" + "d5")\nfn(b"data")\n', encoding="utf-8")
    findings = scan_repository(tmp_path)
    assert any(f["rule_id"] == "CR-CLS-004" and f["engine"] == "python-ast-unified" for f in findings)


def test_scanner_cli_skips_benchmark_json_and_sarif_reports(tmp_path: Path):
    (tmp_path / "benchmark_bandit_BEFORE.json").write_text('{"note": "RSA PKCS1v15 MD5"}', encoding="utf-8")
    (tmp_path / "cryptoradar_results.sarif").write_text('{"note": "RSA ECDSA"}', encoding="utf-8")
    (tmp_path / "cbom_output.json").write_text('{"algorithm": "RSA-2048"}', encoding="utf-8")
    findings = scan_repository(tmp_path)
    assert findings == []
