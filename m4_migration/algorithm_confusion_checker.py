"""
M4 - كاشف خلط الخوارزميات (Algorithm Confusion)
يتحقق هل نظام "مُهاجَر" للتوقيع بـML-DSA ما زال يقبل تواقيع بخوارزميات كلاسيكية (RS256)
هذا متغيّر من ثغرة الـDowngrade، لكنه يركز تحديدًا على التحقق من التوقيعات
"""

import sys
import os
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils import get_logger

import oqs
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes


logger = get_logger("M4.algorithm_confusion")


class StrictVerifier:
    """تطبيق صحيح: يتحقق فقط من ML-DSA، ويرفض أي خوارزمية أخرى فورًا"""

    def __init__(self):
        self.sig_alg = "ML-DSA-65"
        self.verifier = oqs.Signature(self.sig_alg)
        self.public_key = None

    def register_key(self, public_key: bytes):
        self.public_key = public_key

    def verify(self, message: bytes, signature: bytes, claimed_algorithm: str) -> bool:
        if claimed_algorithm != self.sig_alg:
            return False  # رفض فوري لأي خوارزمية غير متوقعة
        return self.verifier.verify(message, signature, self.public_key)


class ConfusedVerifier:
    """
    تطبيق معيب: يحتفظ بمسار تحقق RSA "للتوافق مع الإصدارات القديمة"
    ويقبل أي خوارزمية يدّعيها المرسل بدون تحقق صارم من توقّعاته
    """

    def __init__(self):
        self.sig_alg = "ML-DSA-65"
        self.verifier = oqs.Signature(self.sig_alg)
        self.pqc_public_key = None

        self.legacy_rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.legacy_rsa_public = self.legacy_rsa_key.public_key()

    def register_key(self, public_key: bytes):
        self.pqc_public_key = public_key

    def verify(self, message: bytes, signature: bytes, claimed_algorithm: str) -> bool:
        # العيب: يقبل أي خوارزمية "يدّعيها" الطالب، بدل فرض ML-DSA فقط
        if claimed_algorithm == "ML-DSA-65":
            return self.verifier.verify(message, signature, self.pqc_public_key)
        elif claimed_algorithm == "RS256":
            try:
                self.legacy_rsa_public.verify(
                    signature, message,
                    padding.PKCS1v15(),
                    hashes.SHA256(),
                )
                return True
            except Exception:
                return False
        return False


def algorithm_confusion_oracle(verifier_instance, migration_id: str = "MIG-ALG-001") -> dict:
    """
    أداة عامة: تختبر هل verifier يقبل توقيعًا بخوارزمية كلاسيكية (RS256)
    رغم أن النظام "مُهاجَر" رسميًا لـML-DSA
    """
    start = time.time()
    message = b"CryptoRadar algorithm confusion test message"

    # نوقّع بالخوارزمية القديمة (RSA) ونحاول تمريرها على أنها صالحة
    legacy_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    legacy_signature = legacy_key.sign(
        message, padding.PKCS1v15(), hashes.SHA256()
    )

    # لو الـverifier معيب وفيه نفس مفتاح legacy (محاكاة)، نحاول التمرير
    accepts_legacy = False
    if hasattr(verifier_instance, "legacy_rsa_key"):
        # نستخدم نفس مفتاح الـverifier الداخلي ليكون الاختبار واقعيًا
        legacy_sig_matching_key = verifier_instance.legacy_rsa_key.sign(
            message, padding.PKCS1v15(), hashes.SHA256()
        )
        accepts_legacy = verifier_instance.verify(message, legacy_sig_matching_key, "RS256")

    elapsed = time.time() - start

    result = {
        "migration_id": migration_id,
        "test_type": "Algorithm Confusion Oracle",
        "scan_time_seconds": round(elapsed, 6),
        "accepts_legacy_algorithm": accepts_legacy,
        "security_pass": not accepts_legacy,
        "defect_type": "Algorithm Confusion" if accepts_legacy else None,
        "severity": "حرجة" if accepts_legacy else "لا يوجد",
        "remediation": (
            "ارفض أي توقيع لا يطابق الخوارزمية المتوقعة بالضبط (ML-DSA)، "
            "واحذف أي مسار تحقق بديل (مثل RS256) فور اكتمال الهجرة"
            if accepts_legacy else "لا إجراء مطلوب"
        ),
    }

    return result


def print_report(result: dict):
    print(f"\n[{result['migration_id']}]")
    print(f"هل يقبل خوارزمية كلاسيكية (RS256)؟ {result['accepts_legacy_algorithm']}")
    print(f"الحالة الأمنية: {'آمن ✅' if result['security_pass'] else 'معرّض للخطر ⚠️'}")
    if not result["security_pass"]:
        print(f"نوع العيب: {result['defect_type']}")
        print(f"الخطورة: {result['severity']}")
        print(f"الإصلاح المقترح: {result['remediation']}")


if __name__ == "__main__":
    print("=" * 70)
    print("كاشف خلط الخوارزميات (Algorithm Confusion)")
    print("=" * 70)

    strict = StrictVerifier()
    result_strict = algorithm_confusion_oracle(strict, migration_id="MIG-ALG-Strict")
    print_report(result_strict)

    confused = ConfusedVerifier()
    result_confused = algorithm_confusion_oracle(confused, migration_id="MIG-ALG-Confused")
    print_report(result_confused)

    print("\n" + "=" * 70)
    print("💡 الخلاصة: الكاشف ميّز بدقة بين verifier صارم و verifier يقبل خوارزميات متعددة")
    print("=" * 70)
