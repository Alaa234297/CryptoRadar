"""
M4 - كاشفا: عدم التحقق من الصيغة + فشل التحقق الكامل
يغطيان آخر عيبين من جدول عيوب الهجرة بالوثيقة الأصلية
"""

import sys
import os
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils import get_logger

import oqs

logger = get_logger("M4.format_verification")

# الأحجام الرسمية المتوقعة لـML-DSA-65 (من القياس الفعلي بمشروعنا سابقًا)
EXPECTED_MLDSA65_PUBLIC_KEY_SIZE = 1952
EXPECTED_MLDSA65_SIGNATURE_SIZE_RANGE = (2000, 3500)  # نطاق معقول حول 3309 المقاس فعليًا


class StrictFormatValidator:
    """تطبيق صحيح: يتحقق من حجم وبنية المفتاح/التوقيع قبل أي استخدام"""

    def validate_public_key(self, public_key: bytes) -> bool:
        return len(public_key) == EXPECTED_MLDSA65_PUBLIC_KEY_SIZE

    def validate_signature_format(self, signature: bytes) -> bool:
        low, high = EXPECTED_MLDSA65_SIGNATURE_SIZE_RANGE
        return low <= len(signature) <= high


class NoFormatValidator:
    """تطبيق معيب: يقبل أي بايتات كمفتاح أو توقيع، بدون أي فحص للحجم أو البنية"""

    def validate_public_key(self, public_key: bytes) -> bool:
        return True  # يقبل أي شيء بدون فحص!

    def validate_signature_format(self, signature: bytes) -> bool:
        return True  # يقبل أي شيء بدون فحص!


def format_validation_oracle(validator_instance, migration_id: str = "MIG-FMT-001") -> dict:
    """يختبر هل الـvalidator يرفض بيانات مشوّهة الصيغة (حجم خاطئ)"""
    start = time.time()

    malformed_key = b"\x00" * 10  # مفتاح مزيّف بحجم خاطئ تمامًا (10 بايت بدل 1952)
    malformed_signature = b"\xff" * 5  # توقيع مزيّف بحجم خاطئ (5 بايت بدل ~3309)

    accepts_malformed_key = validator_instance.validate_public_key(malformed_key)
    accepts_malformed_signature = validator_instance.validate_signature_format(malformed_signature)

    elapsed = time.time() - start
    is_vulnerable = accepts_malformed_key or accepts_malformed_signature

    result = {
        "migration_id": migration_id,
        "test_type": "Format Validation Oracle",
        "scan_time_seconds": round(elapsed, 6),
        "accepts_malformed_key": accepts_malformed_key,
        "accepts_malformed_signature": accepts_malformed_signature,
        "security_pass": not is_vulnerable,
        "defect_type": "Format Validation Failure" if is_vulnerable else None,
        "severity": "عالية" if is_vulnerable else "لا يوجد",
        "remediation": (
            "تحقق من حجم وبنية كل مفتاح وتوقيع PQC قبل استخدامه، وفق المواصفات "
            "الرسمية (FIPS 204)، وارفض أي بيانات لا تطابق الحجم المتوقع بدقة"
            if is_vulnerable else "لا إجراء مطلوب"
        ),
    }
    return result


class RealVerifier:
    """تطبيق صحيح: يستدعي فعليًا دالة التحقق الحقيقية من liboqs"""

    def __init__(self):
        self.sig_alg = "ML-DSA-65"
        self.verifier = oqs.Signature(self.sig_alg)

    def verify_signature(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        return self.verifier.verify(message, signature, public_key)


class BrokenVerifier:
    """
    تطبيق معيب: خطأ برمجي بسيط لكنه كارثي - الدالة ترجع True دائمًا
    (هذا النوع من الأخطاء حصل فعليًا بأنظمة حقيقية، أشهرها Apple "goto fail" bug 2014)
    """

    def __init__(self):
        self.sig_alg = "ML-DSA-65"
        self.verifier = oqs.Signature(self.sig_alg)

    def verify_signature(self, message: bytes, signature: bytes, public_key: bytes) -> bool:
        try:
            self.verifier.verify(message, signature, public_key)
        except Exception:
            pass
        return True  # الخطأ الكارثي: يرجع True بغض النظر عن نتيجة التحقق الفعلية!


def verification_bypass_oracle(verifier_instance, migration_id: str = "MIG-VERIFY-001") -> dict:
    """يختبر هل verifier يرفض توقيعًا مزوّرًا تمامًا (رسالة وتوقيع عشوائيين لا علاقة بينهما)"""
    start = time.time()

    with oqs.Signature("ML-DSA-65") as signer:
        legit_public_key = signer.generate_keypair()

    fake_message = b"message that was never actually signed"
    fake_signature = os.urandom(3309)  # توقيع عشوائي تمامًا، مش مرتبط بأي مفتاح حقيقي

    accepts_forged = verifier_instance.verify_signature(fake_message, fake_signature, legit_public_key)

    elapsed = time.time() - start

    result = {
        "migration_id": migration_id,
        "test_type": "Verification Bypass Oracle",
        "scan_time_seconds": round(elapsed, 6),
        "accepts_forged_signature": accepts_forged,
        "security_pass": not accepts_forged,
        "defect_type": "Verification Failure (Signature Bypass)" if accepts_forged else None,
        "severity": "حرجة" if accepts_forged else "لا يوجد",
        "remediation": (
            "راجع منطق دالة التحقق بعناية؛ يجب أن تعيد نتيجة verify() الفعلية "
            "مباشرة دون أي قيمة افتراضية True، ويجب أن يُعامل أي استثناء كفشل تحقق"
            if accepts_forged else "لا إجراء مطلوب"
        ),
    }
    return result


def print_report(result: dict, title: str):
    print(f"\n--- {title} ---")
    for k, v in result.items():
        if k not in ("migration_id", "test_type"):
            print(f"  {k}: {v}")


if __name__ == "__main__":
    print("=" * 70)
    print("كاشف 1: عدم التحقق من الصيغة (Format Validation)")
    print("=" * 70)
    r1 = format_validation_oracle(StrictFormatValidator(), "MIG-FMT-Strict")
    print_report(r1, "Validator صارم")
    r2 = format_validation_oracle(NoFormatValidator(), "MIG-FMT-None")
    print_report(r2, "Validator بدون فحص (معيب)")

    print("\n" + "=" * 70)
    print("كاشف 2: فشل التحقق الكامل (Verification Bypass)")
    print("=" * 70)
    r3 = verification_bypass_oracle(RealVerifier(), "MIG-VERIFY-Real")
    print_report(r3, "Verifier حقيقي")
    r4 = verification_bypass_oracle(BrokenVerifier(), "MIG-VERIFY-Broken")
    print_report(r4, "Verifier معطّل (goto-fail style bug)")

    print("\n" + "=" * 70)
    print("✅ تم الآن تغطية جميع عيوب الهجرة الثمانية من الجدول الأصلي بأدوات كشف تلقائية")
    print("=" * 70)
