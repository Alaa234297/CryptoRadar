from m1_discover.ast_engine import scan_python_source_ast


def severities(code):
    return [f["severity"] for f in scan_python_source_ast(code, "t.py")["findings"] if f["cwe"] == "CWE-798"]


def test_hardcoded_signing_key():
    assert severities('APP_SK = "Zq8vN2pLx7Rt4KmB9wYc"\n') == ["CRITICAL"]


def test_signing_key_from_environment():
    assert severities('import os\nAPP_SK = os.environ["APP_SK"]\n') == []


def test_sk_inside_a_word_is_ignored():
    assert severities('task_name = "Zq8vN2pLx7Rt4KmB9wYc"\n') == []


def test_unicode_table_is_not_a_key():
    assert severities('Sk = "\u00a8\u00af\u00b4\u00b8\u02c2\u02c3\u02c4\u02c5\u02d2\u02d3\u02d4\u02d5\u02d6\u02d7\u02d8\u02d9"\n') == []
