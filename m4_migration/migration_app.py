"""
M4 - وحدة التحقق من الهجرة
محاكاة تطبيق "مُهاجَر" من RSA إلى ML-KEM، لكن فيه عيب Downgrade مقصود
الهدف: إثبات أن الاختبار الوظيفي قد ينجح رغم وجود ثغرة أمنية خطيرة
"""

import oqs
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes


class MigratedKeyExchangeServer:
    """
    خادم 'مُهاجَر' يفترض أنه يستخدم ML-KEM فقط،
    لكنه يحتوي على عيب: لا يزال يقبل RSA كخيار احتياطي (Downgrade)
    """

    def __init__(self):
        self.kem_alg = "ML-KEM-768"
        self.kem = oqs.KeyEncapsulation(self.kem_alg)
        self.kem_public_key = self.kem.generate_keypair()

        # العيب: الخادم احتفظ بمفتاح RSA قديم "للتوافق" ولم يحذفه
        self.legacy_rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def establish_session_pqc(self, ciphertext: bytes) -> bytes:
        """المسار الصحيح: فك تشفير عبر ML-KEM"""
        return self.kem.decap_secret(ciphertext)

    def establish_session_legacy(self, rsa_encrypted_secret: bytes) -> bytes:
        """
        المسار المعيب: يقبل سر مشفّر بـ RSA القديم بدل ML-KEM
        هذا بالضبط عيب الـ Downgrade - الخادم ما كان المفروض يقبل هذا المسار أبدًا
        """
        shared_secret = self.legacy_rsa_key.decrypt(
            rsa_encrypted_secret,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            )
        )
        return shared_secret

    def accepts_legacy_rsa(self) -> bool:
        """يفحص إذا كان الخادم لا يزال يقبل RSA (هذا نفسه دليل الثغرة)"""
        return self.legacy_rsa_key is not None


def test_functional_migration():
    """
    اختبار وظيفي عادي: هل المسار الجديد (ML-KEM) يعمل؟
    هذا النوع من الاختبار هو ما تفحصه فرق QA عادة - وهو سينجح!
    """
    print("=" * 60)
    print("الاختبار الوظيفي: هل يعمل تبادل المفاتيح الجديد (ML-KEM)؟")
    print("=" * 60)

    server = MigratedKeyExchangeServer()

    with oqs.KeyEncapsulation(server.kem_alg) as client:
        ciphertext, client_secret = client.encap_secret(server.kem_public_key)

    server_secret = server.establish_session_pqc(ciphertext)

    functional_success = client_secret == server_secret
    print(f"هل نجح تبادل المفاتيح عبر ML-KEM؟ {functional_success}")
    print("النتيجة: الاختبار الوظيفي نجح ✅ (فريق QA سيوافق على هذا الإصدار)")

    return functional_success


def test_security_migration(server: MigratedKeyExchangeServer):
    """
    الاختبار الأمني: هل الخادم لا يزال يقبل المسار القديم (RSA)؟
    هذا الاختبار هو ما تفتقده فرق QA العادية، وهو سيكشف الثغرة!
    """
    print("=" * 60)
    print("الاختبار الأمني: هل الخادم ما زال يقبل RSA (Downgrade)؟")
    print("=" * 60)

    accepts_legacy = server.accepts_legacy_rsa()

    if accepts_legacy:
        # نحاكي مهاجمًا يجبر الاتصال على استخدام RSA القديم بدل PQC
        fake_secret = b"attacker_controlled_secret_32byt"[:32]
        rsa_public = server.legacy_rsa_key.public_key()
        malicious_ciphertext = rsa_public.encrypt(
            fake_secret,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            )
        )

        recovered_secret = server.establish_session_legacy(malicious_ciphertext)
        downgrade_successful = recovered_secret == fake_secret

        print(f"هل الخادم قبل مسار RSA القديم؟ نعم ⚠️")
        print(f"هل نجح هجوم Downgrade فعليًا؟ {downgrade_successful}")
        print("النتيجة: الاختبار الأمني فشل ❌ - يوجد ثغرة Downgrade خطيرة!")

        return {
            "security_pass": False,
            "defect_type": "Downgrade Attack",
            "severity": "حرجة",
            "exploitable": downgrade_successful,
        }
    else:
        print("الخادم لا يقبل RSA القديم - آمن ✅")
        return {"security_pass": True}


if __name__ == "__main__":
    functional_result = test_functional_migration()
    print()

    server = MigratedKeyExchangeServer()
    security_result = test_security_migration(server)

    print()
    print("=" * 60)
    print("الخلاصة النهائية")
    print("=" * 60)
    print(f"نجاح وظيفي: {functional_result}")
    print(f"نجاح أمني: {security_result.get('security_pass')}")
    if not security_result.get("security_pass"):
        print(f"نوع العيب: {security_result.get('defect_type')}")
        print(f"الخطورة: {security_result.get('severity')}")
        print()
        print("⚠️  هذا بالضبط السيناريو المطلوب إثباته بالمشروع:")
        print("   'الهجرة نجحت وظيفيًا لكنها فشلت أمنيًا'")
    print("=" * 60)
