from m1_discover.ast_engine import scan_python_source_ast


def cwes(code):
    return [f["cwe"] for f in scan_python_source_ast(code, "t.py")["findings"]]


def test_digest_size_only_is_not_reported():
    assert cwes("import hashlib\nn = hashlib.sha1().digest_size\n") == []


def test_hashing_data_is_still_reported():
    assert cwes("import hashlib\nh = hashlib.sha1(data).digest()\n") == ["CWE-328"]
