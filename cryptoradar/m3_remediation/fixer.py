import re
from pathlib import Path

def remediate_file(filepath):
    with open(filepath, 'r') as f:
        content = f.read()

    original_content = content

    # 1. ترقية RSA (1024) إلى التشفير الهجين للتبادل المفتاحي (ML-KEM/Kyber + X25519)
    content = re.sub(
        r'rsa\.generate_private_key\([^)]*key_size=1024[^)]*\)',
        'hybrid_pqc.generate_kem_keypair(kem="ML-KEM-768", classical="X25519")  # [Auto-Fixed: Hybrid PQC]',
        content
    )

    # 2. ترقية SHA1 إلى خوارزمية هاش آمنة كمومياً
    content = re.sub(
        r'hashes\.SHA1\(\)',
        'hashes.SHA3_256()  # [Auto-Fixed: Quantum-Safe Hash]',
        content
    )

    # 3. ترقية ECC (SECP256R1) إلى التشفير الهجين للتواقيع الرقمية (ML-DSA/Dilithium + Ed25519)
    content = re.sub(
        r'ec\.generate_private_key\(ec\.SECP256R1\(\)\)',
        'hybrid_pqc.generate_sign_keypair(sig="ML-DSA-65", classical="Ed25519")  # [Auto-Fixed: Hybrid PQC Signature]',
        content
    )

    if content != original_content:
        # إضافة استدعاء المكتبة الكمومية الجديدة في بداية الملف
        if 'hybrid_pqc' in content and 'import hybrid_pqc' not in original_content:
            content = "from cryptography.hazmat.primitives.pqc import hybrid_pqc  # NIST PQC Standard\n" + content

        # حفظ الملف الجديد باسم ينتهي بـ _secured
        new_path = Path(filepath).with_name(Path(filepath).stem + "_secured.py")
        with open(new_path, 'w') as f:
            f.write(content)
        return True, str(new_path)

    return False, None
