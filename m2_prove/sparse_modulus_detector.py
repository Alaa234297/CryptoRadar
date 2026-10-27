"""
M2 - كاشف انحراف كثافة البتات (Bit Density Anomaly Detector)
أداة فحص إحصائي عام، مستوحاة من اتجاه بحثي حديث (تقرير يونيو 2026 عبر مشروع badkeys)
حول اكتشاف فئة ضعف RSA مرتبطة بكثافة أصفار غير طبيعية بالتمثيل الثنائي لـN

ملاحظة أمانة علمية: هذا تطبيق لمبدأ إحصائي عام (انحراف عن التوزيع المتوقع)،
وليس محاكاة دقيقة لآلية الخلل الأصلية بمولّد الأرقام العشوائية المحدد،
التي لم تُنشر تفاصيلها التقنية الكاملة بمصادرنا المتاحة.
"""

import sys
import os
import time
import math
import random

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils import get_logger

logger = get_logger("M2.bit_density_detector")


def compute_bit_density(n: int) -> dict:
    """يحسب كثافة البتات (نسبة الواحدات) بالتمثيل الثنائي لـ N"""
    binary_repr = bin(n)[2:]
    total_bits = len(binary_repr)
    ones_count = binary_repr.count("1")
    zeros_count = binary_repr.count("0")

    return {
        "total_bits": total_bits,
        "ones_count": ones_count,
        "zeros_count": zeros_count,
        "ones_ratio": round(ones_count / total_bits, 4),
        "zeros_ratio": round(zeros_count / total_bits, 4),
    }


def compute_z_score(total_bits: int, observed_ones: int) -> float:
    """
    عدد الانحرافات المعيارية عن المتوسط المتوقع (50% واحدات)
    باستخدام التقريب الطبيعي لتوزيع ذي الحدين
    """
    expected_ones = total_bits / 2
    std_dev = math.sqrt(total_bits * 0.5 * 0.5)
    if std_dev == 0:
        return 0.0
    return round((observed_ones - expected_ones) / std_dev, 3)


def is_bit_density_anomalous(n: int, z_threshold: float = 4.0) -> dict:
    """
    يفحص هل N يُظهر كثافة بتات غير طبيعية إحصائيًا
    z_threshold=4.0: احتمال الحدوث بالصدفة أقل من 0.006%
    """
    logger.debug(f"فحص كثافة البتات على N ({len(str(n))} رقم)")
    start = time.time()

    density = compute_bit_density(n)
    z_score = compute_z_score(density["total_bits"], density["ones_count"])
    is_anomalous = abs(z_score) > z_threshold

    elapsed = time.time() - start

    result = {
        "total_bits": density["total_bits"],
        "ones_ratio": density["ones_ratio"],
        "z_score": z_score,
        "anomalous": is_anomalous,
        "scan_time_seconds": round(elapsed, 6),
    }

    if is_anomalous:
        logger.warning(f"كثافة بتات غير طبيعية! z-score={z_score}")
    else:
        logger.info(f"كثافة البتات طبيعية إحصائيًا (z-score={z_score})")

    return result


def generate_biased_sparse_number(bit_size: int, zero_probability: float = 0.75) -> int:
    """
    يولّد رقمًا بسيطًا (غير أولي بالضرورة) بكثافة أصفار منحازة عمدًا
    يُستخدم فقط لإثبات أن الكاشف الإحصائي يميّز الانحراف، بمعزل عن توليد مفتاح RSA فعلي
    """
    bits = ["1"]  # البت الأعلى دائمًا 1
    for _ in range(bit_size - 1):
        bit = "0" if random.random() < zero_probability else "1"
        bits.append(bit)
    return int("".join(bits), 2)


if __name__ == "__main__":
    print("=" * 70)
    print("كاشف انحراف كثافة البتات (Bit Density Anomaly Detector)")
    print("مستوحى من تقرير بحثي حديث (يونيو 2026) حول فئة ضعف RSA جديدة")
    print("=" * 70)

    print("\n--- اختبار 1: مفتاح RSA حقيقي وسليم (1024 بت، من مكتبة cryptography) ---")
    from cryptography.hazmat.primitives.asymmetric import rsa
    normal_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    normal_n = normal_key.public_key().public_numbers().n
    result1 = is_bit_density_anomalous(normal_n)
    print(f"نسبة الواحدات: {result1['ones_ratio']*100}% | z-score: {result1['z_score']}")
    print(f"النتيجة: {'⚠️ نمط غير طبيعي!' if result1['anomalous'] else '✅ طبيعي إحصائيًا'}")

    print("\n--- اختبار 2: رقم بكثافة أصفار منحازة عمدًا (75% أصفار) ---")
    sparse_number = generate_biased_sparse_number(bit_size=512, zero_probability=0.75)
    result2 = is_bit_density_anomalous(sparse_number)
    print(f"نسبة الواحدات: {result2['ones_ratio']*100}% | z-score: {result2['z_score']}")
    print(f"النتيجة: {'⚠️ نمط غير طبيعي!' if result2['anomalous'] else '✅ طبيعي إحصائيًا'}")

    print("\n--- اختبار 3: عشرة مفاتيح RSA حقيقية متتالية (فحص false positive rate) ---")
    false_positives = 0
    for i in range(10):
        key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        n = key.public_key().public_numbers().n
        r = is_bit_density_anomalous(n)
        if r["anomalous"]:
            false_positives += 1
    print(f"عدد الإنذارات الكاذبة من أصل 10 مفاتيح سليمة: {false_positives}")

    print("\n" + "=" * 70)
    print("💡 ملاحظة أمانة علمية:")
    print("   هذا كاشف عام لانحراف إحصائي، مستوحى من اتجاه بحثي حديث (يونيو 2026).")
    print("   لا يحاكي الآلية الدقيقة لخلل RNG الأصلي (غير موثقة بالكامل بمصادرنا)،")
    print("   بل يطبّق مبدأ 'فحص عشوائية البتات' كأداة كشف شذوذ عامة وقابلة للتطبيق")
    print("   على أي N بغض النظر عن مصدر الخلل المحتمل.")
    print("=" * 70)
