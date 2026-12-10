from pathlib import Path
from auto_remediate import remediate_source, remediate_file
from scanner_cli import scan_repository


def test_remediate_rsa_ecc_and_md5():
    vuln_code = (
        "import hashlib\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa, ec\n"
        "k1 = rsa.generate_private_key(public_exponent=65537, key_size=2048)\n"
        "k2 = ec.generate_private_key(ec.SECP256R1())\n"
        "digest = hashlib.md5(b'secret').hexdigest()\n"
    )
    patched, count = remediate_source(vuln_code)
    assert count == 3
    assert 'oqs.KeyEncapsulation("ML-KEM-768")' in patched
    assert 'oqs.Signature("ML-DSA-65")' in patched
    assert "hashlib.sha256(" in patched
    assert "import oqs" in patched


def test_remediated_file_passes_scanner_with_zero_findings(tmp_path: Path):
    sample = tmp_path / "legacy_crypto.py"
    sample.write_text(
        "import hashlib\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa\n"
        "key = rsa.generate_private_key(65537, 2048)\n"
        "h = hashlib.sha1(b'data').hexdigest()\n",
        encoding="utf-8",
    )
    assert len(scan_repository(tmp_path)) >= 2

    res = remediate_file(sample, apply=True)
    assert res["applied"] is True
    assert (tmp_path / "legacy_crypto.py.bak").exists()
    assert scan_repository(tmp_path) == []
