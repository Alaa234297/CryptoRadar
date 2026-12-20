import ast
from m6_ui.v2_extensions import SemanticCryptoASTVisitor


def _scan(code: str):
    visitor = SemanticCryptoASTVisitor(code, filename="probe.py")
    visitor.visit(ast.parse(code))
    return visitor.findings


def test_no_false_positive_on_nist_pqc_and_comments():
    code = (
        'algo = "ML-DSA-65"\n'
        'kem = "ML-KEM-768"\n'
        '# Avoid md5, sha1, and RSA-1024\n'
        'NOTE = "Deprecated: sha1"\n'
    )
    assert _scan(code) == []


def test_aliased_import_sha1_detected():
    code = 'from hashlib import sha1 as s\nd = s(b"hello").hexdigest()\n'
    findings = _scan(code)
    assert any(f["rule_id"] == "CR-HASH-002" for f in findings)


def test_getattr_concat_md5_detected():
    code = 'import hashlib\nfn = getattr(hashlib, "m" + "d5")\nd = fn(b"hello").hexdigest()\n'
    findings = _scan(code)
    assert any(f["rule_id"] == "CR-HASH-001" for f in findings)


def test_multiline_constant_propagation_sha1_detected():
    code = (
        'import hashlib\n'
        'p1 = "sh"\n'
        'p2 = "a1"\n'
        'alg = p1 + p2\n'
        'fn = getattr(hashlib, alg)\n'
        'd = fn(b"hello").hexdigest()\n'
    )
    findings = _scan(code)
    assert any(f["rule_id"] == "CR-HASH-002" for f in findings)


def test_importlib_concat_md5_detected():
    code = 'import importlib\nh = importlib.import_module("hash" + "lib")\nd = h.md5(b"hello").hexdigest()\n'
    findings = _scan(code)
    assert any(f["rule_id"] == "CR-HASH-001" for f in findings)


def test_hashlib_new_concat_md5_and_safe_sha256():
    assert any(f["rule_id"] == "CR-HASH-001" for f in _scan('import hashlib\nh = hashlib.new("m" + "d5", b"hello")\n'))
    assert _scan('import hashlib\nh = hashlib.new("sha256", b"hello")\n') == []


def test_getattr_sha256_and_rsa_3072_clean():
    code = (
        'import hashlib\n'
        'fn = getattr(hashlib, "sha" + "256")\n'
        'd = fn(b"hello").hexdigest()\n'
        'from cryptography.hazmat.primitives.asymmetric import rsa\n'
        'k = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n'
    )
    assert _scan(code) == []


def test_runtime_argv_limit_not_flagged():
    code = 'import hashlib, sys\nfn = getattr(hashlib, sys.argv[1])\nd = fn(b"hello").hexdigest()\n'
    assert _scan(code) == []
