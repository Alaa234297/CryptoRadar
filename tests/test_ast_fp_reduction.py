"""
اختبارات تقليل الإنذارات الكاذبة (False Positive Reduction) لمحرك m1_discover/ast_engine.py
Fix 1: usedforsecurity=False (Python 3.9+) لا يُعد استخدام MD5/SHA-1 ضعيفاً
Fix 2: أنماط Regex الشرعية لا تُعد أسراراً مكتوبة مباشرة (CWE-798)
"""
from m1_discover.ast_engine import scan_python_source_ast


def test_md5_with_usedforsecurity_false_is_downgraded_to_info():
    code = 'import hashlib\nh = hashlib.md5(b"x", usedforsecurity=False)\n'
    result = scan_python_source_ast(code, "test.py")
    hash_findings = [f for f in result["findings"] if f.get("cwe") == "CWE-328"]
    assert len(hash_findings) == 1
    assert hash_findings[0]["severity"] == "INFO"


def test_md5_without_usedforsecurity_flag_still_flagged_as_high():
    code = 'import hashlib\nh = hashlib.md5(b"x")\n'
    result = scan_python_source_ast(code, "test.py")
    hash_findings = [f for f in result["findings"] if f.get("cwe") == "CWE-328"]
    assert len(hash_findings) == 1
    assert hash_findings[0]["severity"] == "HIGH"


def test_sha1_with_usedforsecurity_false_is_downgraded_to_info():
    code = 'import hashlib\nh = hashlib.sha1(b"x", usedforsecurity=False)\n'
    result = scan_python_source_ast(code, "test.py")
    hash_findings = [f for f in result["findings"] if f.get("cwe") == "CWE-328"]
    assert len(hash_findings) == 1
    assert hash_findings[0]["severity"] == "INFO"


def test_regex_pattern_named_token_is_not_flagged_as_hardcoded_secret():
    code = 'token = r"[-!#$%&\'*+.^_`|~0-9a-zA-Z]+"\n'
    result = scan_python_source_ast(code, "test.py")
    secret_findings = [f for f in result["findings"] if f.get("cwe") == "CWE-798"]
    assert len(secret_findings) == 0


def test_real_hardcoded_api_token_is_still_flagged():
    # قيمة اختبار آمنة ومُركّبة عمداً (NOT a real credential pattern) لتفادي GitHub Secret Scanning
    code = 'api_token = "TEST_FAKE_CREDENTIAL_abc123xyz789_NOT_REAL"\n'
    result = scan_python_source_ast(code, "test.py")
    secret_findings = [f for f in result["findings"] if f.get("cwe") == "CWE-798"]
    assert len(secret_findings) == 1


def test_real_hardcoded_password_is_still_flagged():
    code = 'password = "MySecretP@ssw0rd123"\n'
    result = scan_python_source_ast(code, "test.py")
    secret_findings = [f for f in result["findings"] if f.get("cwe") == "CWE-798"]
    assert len(secret_findings) == 1


def _secret_severities(code):
    result = scan_python_source_ast(code, "test.py")
    return [f["severity"] for f in result["findings"] if f.get("cwe") == "CWE-798"]


def test_password_with_symbols_is_not_mistaken_for_regex():
    assert _secret_severities('password = "My.Secret+123"\n') == ["CRITICAL"]


def test_weak_password_is_still_critical():
    assert _secret_severities('db_password = "admin123"\n') == ["CRITICAL"]


def test_field_name_is_info():
    assert _secret_severities('PASSWORD_FIELD = "password"\n') == ["INFO"]


def test_sentinel_is_info():
    assert _secret_severities('_DEFAULT_TOKEN = "_sa_default"\n') == ["INFO"]


def test_secret_keyword_argument():
    assert _secret_severities('db.connect(password="admin123")\n') == ["CRITICAL"]


def test_secret_in_dict():
    assert _secret_severities('cfg = {"password": "admin123"}\n') == ["CRITICAL"]


def test_secret_value_with_metadata_suffix():
    assert _secret_severities('password_prefix = "Summer2026!"\n') == ["CRITICAL"]


def test_parameter_name_mapping_is_not_a_secret():
    assert _secret_severities('f(password="passwd")\n') == []
