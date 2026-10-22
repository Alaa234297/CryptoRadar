"""
M4 - وحدة التحقق من الهجرة
تطبيق هجين (X25519 + ML-KEM): نسخة صحيحة ونسخة معيبة (دمج ناقص) للمقارنة
"""

import oqs
import hashlib
from cryptography.hazmat.primitives.asymmetric import x25519


class CorrectHybridExchange:
    """
    دمج هجين صحيح: يجمع سر X25519 وسر ML-KEM معًا عبر KDF
    حتى لو انكسر أحد الخوارزميتين مستقبلًا، التانية لسا تحمي الاتصال
    """

    def __init__(self):
        self.x25519_private = x25519.X25519PrivateKey.generate()
        self.x25519_public = self.x25519_private.public_key()

        self.kem = oqs.KeyEncapsulation("ML-KEM-768")
        self.kem_public_key = self.kem.generate_keypair()

    def combine_secrets(self, x25519_secret: bytes, kem_secret: bytes) -> bytes:
        """يدمج السرّين معًا عبر KDF - هذا هو الدمج الصحيح"""
        combined_input = x25519_secret + kem_secret
        final_key = hashlib.sha256(combined_input).digest()
        return final_key


class BrokenHybridExchange:
    """
    دمج هجين معيب: يحتفظ بمفتاح ML-KEM لكن لا يستخدمه فعليًا بالحسابات النهائية
    هذا عيب خطير - يبدو كأنه هجين، لكنه فعليًا كلاسيكي بحت (X25519 فقط)
    """

    def __init__(self):
        self.x25519_private = x25519.X25519PrivateKey.generate()
        self.x25519_public = self.x25519_private.public_key()

        # يولّد مفتاح ML-KEM "للمظهر" لكن لن يُستخدم فعليًا بالدمج النهائي
        self.kem = oqs.KeyEncapsulation("ML-KEM-768")
        self.kem_public_key = self.kem.generate_keypair()

    def combine_secrets(self, x25519_secret: bytes, kem_secret: bytes) -> bytes:
        """
        العيب هنا: kem_secret يُستقبل كمعامل لكن لا يُستخدم إطلاقًا بالحساب!
        النتيجة فعليًا تعتمد فقط على X25519 - الحماية الكمية وهمية بالكامل
        """
        final_key = hashlib.sha256(x25519_secret).digest()  # kem_secret مفقود عمدًا هنا
        return final_key


def simulate_exchange(hybrid_impl, label: str) -> dict:
    """يحاكي تبادل مفاتيح كامل باستخدام تطبيق هجين معيّن، ويرجع تفاصيل الدمج"""
    print(f"\n--- محاكاة: {label} ---")

    # محاكاة تبادل X25519
    peer_x25519_private = x25519.X25519PrivateKey.generate()
    peer_x25519_public = peer_x25519_private.public_key()
    x25519_shared = hybrid_impl.x25519_private.exchange(peer_x25519_public)

    # محاكاة تبادل ML-KEM
    with oqs.KeyEncapsulation("ML-KEM-768") as client_kem:
        ciphertext, kem_shared = client_kem.encap_secret(hybrid_impl.kem_public_key)

    final_key = hybrid_impl.combine_secrets(x25519_shared, kem_shared)

    # اختبار: هل تغيير سر ML-KEM يؤثر على المفتاح النهائي؟ (هذا يكشف العيب)
    fake_kem_shared = b"\x00" * len(kem_shared)
    final_key_with_fake_kem = hybrid_impl.combine_secrets(x25519_shared, fake_kem_shared)

    kem_actually_used = final_key != final_key_with_fake_kem

    print(f"المفتاح النهائي (مع ML-KEM الحقيقي): {final_key.hex()[:20]}...")
    print(f"المفتاح النهائي (مع ML-KEM مزيّف): {final_key_with_fake_kem.hex()[:20]}...")
    print(f"هل تغيير سر ML-KEM أثّر على النتيجة؟ {kem_actually_used}")

    return {
        "label": label,
        "kem_actually_contributes": kem_actually_used,
        "verdict": "دمج هجين صحيح ✅" if kem_actually_used else "دمج هجين ناقص ⚠️ (ML-KEM مُتجاهَل فعليًا)",
    }


if __name__ == "__main__":
    print("=" * 60)
    print("اختبار الدمج الهجين: صحيح مقابل معيب")
    print("=" * 60)

    correct = CorrectHybridExchange()
    correct_result = simulate_exchange(correct, "التطبيق الصحيح")

    broken = BrokenHybridExchange()
    broken_result = simulate_exchange(broken, "التطبيق المعيب")

    print("\n" + "=" * 60)
    print("الخلاصة")
    print("=" * 60)
    print(f"{correct_result['label']}: {correct_result['verdict']}")
    print(f"{broken_result['label']}: {broken_result['verdict']}")
    print("=" * 60)
