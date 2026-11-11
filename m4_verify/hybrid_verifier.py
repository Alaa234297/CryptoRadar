import hashlib

class HybridPQCVerifier:
    @staticmethod
    def verify(rsa_ss: bytes, mlkem_ss: bytes, derived_key: bytes) -> bool:
        combined_ss = rsa_ss + mlkem_ss
        expected_key = hashlib.hkdf_extract(salt=b"CryptoRadar-PQC-Salt", ikm=combined_ss)
        return hashlib.sha256(expected_key).digest()[:16] == derived_key[:16]

if __name__ == "__main__":
    rsa_s, pqc_s = b"rsa_secret", b"kyber_secret"
    derived = hashlib.sha256(hashlib.hkdf_extract(salt=b"CryptoRadar-PQC-Salt", ikm=rsa_s + pqc_s)).digest()
    print(f"[M4] Hybrid Verification -> {HybridPQCVerifier.verify(rsa_s, pqc_s, derived)}")
