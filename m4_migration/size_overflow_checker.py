"""
M4 - كاشف تجاوز الحجم (Size Overflow)
يتحقق هل توقيعات/مفاتيح PQC الجديدة تتجاوز الحدود التشغيلية المفترضة
(JWT headers, cookies, DB fields) المصممة أصلاً لأحجام RSA الأصغر
"""

import sys
import os
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils import get_logger

import oqs

logger = get_logger("M4.size_overflow")


# حدود تشغيلية شائعة بأنظمة حقيقية (موثقة بمعايير الويب الشائعة)
COMMON_SIZE_LIMITS = {
    "HTTP Header (typical)": 8 * 1024,       # 8KB - حد شائع بخوادم الويب (nginx افتراضيًا)
    "Cookie (RFC 6265)": 4 * 1024,            # 4KB - الحد المعياري لحجم الكوكي
    "JWT in URL query param": 2 * 1024,       # 2KB - حد عملي شائع لمعاملات URL
    "Database VARCHAR(500)": 500,             # قيد شائع بقواعد بيانات قديمة التصميم
}

# أحجام RSA التقليدية (بايت) للمقارنة
RSA_SIGNATURE_SIZES = {
    "RSA-2048": 256,
    "RSA-4096": 512,
}


def measure_pqc_signature_sizes() -> dict:
    """يقيس أحجام التوقيعات الفعلية لخوارزميات ML-DSA المختلفة"""
    sizes = {}
    for alg in ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]:
        with oqs.Signature(alg) as signer:
            public_key = signer.generate_keypair()
            signature = signer.sign(b"test message for size measurement")
            sizes[alg] = {
                "public_key_bytes": len(public_key),
                "signature_bytes": len(signature),
            }
    return sizes


def check_size_overflow_risk(signature_size_bytes: int, context_name: str = "تطبيق عام") -> dict:
    """
    يتحقق هل حجم توقيع معيّن يتجاوز الحدود التشغيلية الشائعة
    """
    start = time.time()

    violations = []
    for limit_name, limit_bytes in COMMON_SIZE_LIMITS.items():
        if signature_size_bytes > limit_bytes:
            violations.append({
                "limit_name": limit_name,
                "limit_bytes": limit_bytes,
                "exceeded_by_bytes": signature_size_bytes - limit_bytes,
                "exceeded_by_percent": round(100 * (signature_size_bytes - limit_bytes) / limit_bytes, 1),
            })

    elapsed = time.time() - start
    has_overflow_risk = len(violations) > 0

    result = {
        "context": context_name,
        "signature_size_bytes": signature_size_bytes,
        "scan_time_seconds": round(elapsed, 6),
        "violations": violations,
        "security_pass": not has_overflow_risk,
        "defect_type": "Size Overflow" if has_overflow_risk else None,
        "severity": "متوسطة إلى عالية" if has_overflow_risk else "لا يوجد",
        "remediation": (
            "راجع حدود البنية التحتية (حجم Header، Cookie، أعمدة قاعدة البيانات) وحدّثها "
            "لتستوعب أحجام PQC الأكبر، أو استخدم SLH-DSA (FIPS 205) إذا كان حجم المفتاح "
            "العام أولوية، مع العلم أن توقيعاته أكبر من ML-DSA"
            if has_overflow_risk else "لا إجراء مطلوب"
        ),
    }

    return result


def print_report(result: dict):
    print(f"\n[{result['context']}] حجم التوقيع: {result['signature_size_bytes']} بايت")
    if result["violations"]:
        for v in result["violations"]:
            print(f"  ⚠️ يتجاوز '{v['limit_name']}' ({v['limit_bytes']} بايت) بنسبة {v['exceeded_by_percent']}%")
    else:
        print(f"  ✅ ضمن كل الحدود التشغيلية الشائعة")


if __name__ == "__main__":
    print("=" * 70)
    print("كاشف تجاوز الحجم - مقارنة RSA بـ ML-DSA")
    print("=" * 70)

    print("\nقياس أحجام التوقيعات الفعلية...")
    pqc_sizes = measure_pqc_signature_sizes()

    print("\n" + "=" * 70)
    print("مقارنة الأحجام (بايت)")
    print("=" * 70)
    for alg, sizes in pqc_sizes.items():
        print(f"{alg}: مفتاح عام={sizes['public_key_bytes']}, توقيع={sizes['signature_bytes']}")
    for alg, size in RSA_SIGNATURE_SIZES.items():
        print(f"{alg}: توقيع={size} (للمقارنة)")

    print("\n" + "=" * 70)
    print("فحص مخاطر تجاوز الحجم لكل خوارزمية")
    print("=" * 70)

    for alg, sizes in pqc_sizes.items():
        result = check_size_overflow_risk(sizes["signature_bytes"], context_name=alg)
        print_report(result)

    print("\n" + "=" * 70)
    print("للمقارنة: RSA-2048 (256 بايت)")
    rsa_result = check_size_overflow_risk(256, context_name="RSA-2048")
    print_report(rsa_result)
    print("=" * 70)
