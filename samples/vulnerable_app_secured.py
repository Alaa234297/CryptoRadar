from cryptography.hazmat.primitives.pqc import hybrid_pqc  # NIST PQC Standard
from cryptography.hazmat.primitives.asymmetric import rsa

def generate_user_token():
    print("Generating keys...")
    private_key = hybrid_pqc.generate_kem_keypair(kem="ML-KEM-768", classical="X25519")  # [Auto-Fixed: Hybrid PQC]
    return private_key
