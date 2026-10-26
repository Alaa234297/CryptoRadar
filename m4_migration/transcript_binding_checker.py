"""
M4 - كاشف "الدمج بلا ربط" (Unbound Hybrid Combination)
يتحقق هل السر النهائي مربوط فعليًا بنص المصافحة (handshake transcript)
عدم الربط يسمح بهجمات إعادة الترتيب أو الاستبدال
"""

import sys
import os
import hashlib
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils import get_logger

logger = get_logger("M4.transcript_binding")


class BoundKeyDerivation:
    """تطبيق صحيح: يربط السر النهائي بنص المصافحة كاملاً"""

    def derive(self, classical_secret: bytes, pqc_secret: bytes, transcript: bytes) -> bytes:
        combined = classical_secret + pqc_secret + transcript
        return hashlib.sha256(combined).digest()


class UnboundKeyDerivation:
    """
    تطبيق معيب: يتجاهل نص المصافحة تمامًا بالدمج النهائي
    (العيب موجود فعليًا بأنظمة حقيقية صُممت دمجها الهجين دون مراجعة بروتوكول الربط بالكامل)
    """

    def derive(self, classical_secret: bytes, pqc_secret: bytes, transcript: bytes) -> bytes:
        combined = classical_secret + pqc_secret  # transcript مفقود عمدًا هنا
        return hashlib.sha256(combined).digest()


def transcript_binding_oracle(derive_function, secret_size: int = 32) -> dict:
    """
    أداة عامة: تتحقق هل تغيير نص المصافحة (transcript) يؤثر على المفتاح النهائي
    إذا لم يؤثر => دمج بلا ربط => عرضة لهجمات إعادة الترتيب/الاستبدال
    """
    import os as os_module

    start = time.time()

    classical_secret = os_module.urandom(secret_size)
    pqc_secret = os_module.urandom(secret_size)

    transcript_a = b"client_hello||server_hello||key_exchange_v1"
    transcript_b = b"client_hello||server_hello||key_exchange_v2_TAMPERED"

    key_with_transcript_a = derive_function(classical_secret, pqc_secret, transcript_a)
    key_with_transcript_b = derive_function(classical_secret, pqc_secret, transcript_b)

    transcript_affects_key = key_with_transcript_a != key_with_transcript_b
    elapsed = time.time() - start

    is_bound = transcript_affects_key

    result = {
        "test_type": "Transcript Binding Oracle",
        "scan_time_seconds": round(elapsed, 6),
        "transcript_affects_final_key": transcript_affects_key,
        "is_properly_bound": is_bound,
        "security_pass": is_bound,
        "defect_type": None if is_bound else "Unbound Hybrid Combination",
        "severity": "لا يوجد" if is_bound else "عالية",
        "remediation": (
            "لا إجراء مطلوب"
            if is_bound else
            "اربط السر النهائي بنص المصافحة الكامل (transcript) عبر تضمينه بمدخلات KDF، "
            "لمنع هجمات إعادة الترتيب أو استبدال رسائل المصافحة"
        ),
    }

    return result


def print_report(result: dict, label: str):
    print(f"\n--- {label} ---")
    print(f"هل نص المصافحة يؤثر على المفتاح النهائي؟ {result['transcript_affects_final_key']}")
    print(f"الحالة الأمنية: {'آمن ✅' if result['security_pass'] else 'معرّض للخطر ⚠️'}")
    if not result["security_pass"]:
        print(f"نوع العيب: {result['defect_type']}")
        print(f"الخطورة: {result['severity']}")
        print(f"الإصلاح المقترح: {result['remediation']}")


if __name__ == "__main__":
    print("=" * 70)
    print("كاشف الدمج بلا ربط (Unbound Hybrid Combination Detector)")
    print("=" * 70)

    bound = BoundKeyDerivation()
    result_bound = transcript_binding_oracle(bound.derive)
    print_report(result_bound, "التطبيق الصحيح (مربوط بالمصافحة)")

    unbound = UnboundKeyDerivation()
    result_unbound = transcript_binding_oracle(unbound.derive)
    print_report(result_unbound, "التطبيق المعيب (غير مربوط)")

    print("\n" + "=" * 70)
    print("💡 الخلاصة: الكاشف ميّز بدقة بين التطبيقين بدون معرفة مسبقة ببنيتهما الداخلية")
    print("=" * 70)
