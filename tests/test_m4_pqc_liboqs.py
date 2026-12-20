import os
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    import oqs
except ImportError:
    if os.environ.get("CR_REQUIRE_LIBOQS") == "1":
        raise
    pytest.skip("liboqs-python not installed in lightweight environment", allow_module_level=True)


def test_ml_kem_768_fips203_roundtrip_and_tamper_rejection():
    with oqs.KeyEncapsulation("ML-KEM-768") as server, oqs.KeyEncapsulation("ML-KEM-768") as client:
        pk = server.generate_keypair()
        assert len(pk) == 1184  # NIST FIPS 203 ML-KEM-768 public key size
        ct, ss_client = client.encap_secret(pk)
        assert len(ct) == 1088  # NIST FIPS 203 ciphertext size
        assert len(ss_client) == 32
        ss_server = server.decap_secret(ct)
        assert ss_client == ss_server

        # IND-CCA2 implicit rejection on tampered ciphertext
        tampered_ct = bytes([ct[0] ^ 0xFF]) + ct[1:]
        ss_tampered = server.decap_secret(tampered_ct)
        assert ss_tampered != ss_client


def test_ml_dsa_65_fips204_sign_verify_and_tamper_rejection():
    msg = b"CryptoRadar PQC transaction payload"
    with oqs.Signature("ML-DSA-65") as signer, oqs.Signature("ML-DSA-65") as verifier:
        pk = signer.generate_keypair()
        assert len(pk) == 1952  # NIST FIPS 204 ML-DSA-65 public key size
        sig = signer.sign(msg)
        assert 3000 <= len(sig) <= 3309
        assert verifier.verify(msg, sig, pk) is True
        assert verifier.verify(msg + b"!", sig, pk) is False
        bad_sig = bytes([sig[0] ^ 0x01]) + sig[1:]
        assert verifier.verify(msg, bad_sig, pk) is False


def test_hybrid_x25519_ml_kem_768_combiner_binds_both_secrets():
    s_priv = x25519.X25519PrivateKey.generate()
    c_priv = x25519.X25519PrivateKey.generate()
    ecdh_ss = c_priv.exchange(s_priv.public_key())

    with oqs.KeyEncapsulation("ML-KEM-768") as server, oqs.KeyEncapsulation("ML-KEM-768") as client:
        pk = server.generate_keypair()
        ct, kem_ss = client.encap_secret(pk)
        assert server.decap_secret(ct) == kem_ss

    def derive(classic: bytes, pqc: bytes) -> bytes:
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"X25519-MLKEM768").derive(classic + pqc)

    k1 = derive(ecdh_ss, kem_ss)
    k2 = derive(ecdh_ss, bytes([kem_ss[0] ^ 0xFF]) + kem_ss[1:])
    assert k1 != k2  # Proves PQC secret genuinely contributes to the derived session key


def test_ml_dsa_nist_security_level_size_progression():
    sizes = {}
    for alg in ("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"):
        with oqs.Signature(alg) as signer:
            pk = signer.generate_keypair()
            sig = signer.sign(b"size-check")
            sizes[alg] = (len(pk), len(sig))
    assert sizes["ML-DSA-44"][0] < sizes["ML-DSA-65"][0] < sizes["ML-DSA-87"][0]
    assert sizes["ML-DSA-44"][1] < sizes["ML-DSA-65"][1] < sizes["ML-DSA-87"][1]


def test_strict_pqc_policy_rejects_classic_rsa_algorithm_confusion():
    def verify_strict_pqc(claimed_alg: str, msg: bytes, sig: bytes, pk: bytes) -> bool:
        if claimed_alg != "ML-DSA-65":
            return False
        with oqs.Signature("ML-DSA-65") as verifier:
            return verifier.verify(msg, sig, pk)

    msg = b"auth-token"
    with oqs.Signature("ML-DSA-65") as signer:
        pk = signer.generate_keypair()
        sig = signer.sign(msg)

    assert verify_strict_pqc("ML-DSA-65", msg, sig, pk) is True
    assert verify_strict_pqc("RS256", msg, sig, pk) is False
    assert verify_strict_pqc("none", msg, sig, pk) is False
