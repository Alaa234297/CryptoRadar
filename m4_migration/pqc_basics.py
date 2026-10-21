"""
M4 - وحدة التحقق من الهجرة
اختبار أساسي: توليد مفاتيح ML-KEM وتبادل سر مشترك، وتوليد/توقيع ML-DSA
"""

import oqs


def test_ml_kem_exchange():
    """يختبر تبادل مفاتيح كامل باستخدام ML-KEM-768"""
    print("=" * 50)
    print("اختبار ML-KEM-768 (تبادل المفاتيح)")
    print("=" * 50)

    kem_alg = "ML-KEM-768"

    # الطرف المستقبل (Bob) يولّد زوج مفاتيح
    with oqs.KeyEncapsulation(kem_alg) as bob:
        public_key = bob.generate_keypair()

        # الطرف المرسل (Alice) يستخدم المفتاح العام لتوليد سر مشترك + نص مشفّر
        with oqs.KeyEncapsulation(kem_alg) as alice:
            ciphertext, shared_secret_alice = alice.encap_secret(public_key)

        # Bob يفك تشفير النص للحصول على نفس السر المشترك
        shared_secret_bob = bob.decap_secret(ciphertext)

        match = shared_secret_alice == shared_secret_bob

        print(f"حجم المفتاح العام: {len(public_key)} بايت")
        print(f"حجم النص المشفّر: {len(ciphertext)} بايت")
        print(f"حجم السر المشترك: {len(shared_secret_alice)} بايت")
        print(f"هل السر المشترك متطابق بين الطرفين؟ {match}")

    return match


def test_ml_dsa_signature():
    """يختبر توليد مفتاح وتوقيع والتحقق باستخدام ML-DSA-65"""
    print("=" * 50)
    print("اختبار ML-DSA-65 (التوقيع الرقمي)")
    print("=" * 50)

    sig_alg = "ML-DSA-65"
    message = b"CryptoRadar test message for PQC signature"

    with oqs.Signature(sig_alg) as signer:
        public_key = signer.generate_keypair()
        signature = signer.sign(message)

    with oqs.Signature(sig_alg) as verifier:
        is_valid = verifier.verify(message, signature, public_key)

    print(f"حجم المفتاح العام: {len(public_key)} بايت")
    print(f"حجم التوقيع: {len(signature)} بايت")
    print(f"هل التوقيع صالح؟ {is_valid}")

    return is_valid


if __name__ == "__main__":
    kem_result = test_ml_kem_exchange()
    print()
    sig_result = test_ml_dsa_signature()
    print()
    print("=" * 50)
    print(f"النتيجة النهائية: KEM={'نجح' if kem_result else 'فشل'} | DSA={'نجح' if sig_result else 'فشل'}")
    print("=" * 50)
