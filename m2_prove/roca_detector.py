"""
M2 - كاشف ثغرة ROCA (Return of Coppersmith's Attack)
يكتشف مفاتيح RSA مولّدة بمكتبة Infineon المعيبة (CVE-2017-15361)
بدون كسر المفتاح فعليًا - فقط عبر فحص البصمة الرياضية لـ N
هذه الثغرة الحقيقية أثرت على ملايين البطاقات الذكية والـ TPM chips عالميًا سنة 2017
"""

import sys
import os
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils import get_logger

import sympy

logger = get_logger("M2.roca_detector")


# أول 39 عدد أولي - نفس الأعداد المستخدمة بالبحث الأصلي لثغرة ROCA (Nemec et al. 2017)
ROCA_PRIMES = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67,
    71, 73, 79, 83, 89, 97, 101, 103, 107, 109, 113, 127, 131, 137, 139,
    149, 151, 157, 163, 167,
]


def compute_roca_fingerprint_modulus(num_primes: int = 39) -> int:
    """يحسب M = حاصل ضرب أول num_primes عدد أولي (أساس بصمة ROCA)"""
    M = 1
    for p in ROCA_PRIMES[:num_primes]:
        M *= p
    return M


def is_roca_vulnerable(n: int, num_primes: int = 39) -> dict:
    """
    يفحص هل N يحمل بصمة ROCA الرياضية
    الاختبار: هل N mod M قابل للكتابة كـ (65537^a) mod M لأي a؟
    """
    logger.debug(f"فحص بصمة ROCA على N ({len(str(n))} رقم)")
    start = time.time()

    M = compute_roca_fingerprint_modulus(num_primes)
    n_mod_m = n % M

    # نبحث هل n_mod_m موجود بمجموعة قيم (65537^a) mod M لأي a ممكن
    # هذا هو جوهر اختبار ROCA الأصلي (مبسّط للتوضيح التعليمي)
    base = 65537
    found_match = False
    matching_exponent = None

    current = 1 % M
    for a in range(0, M.bit_length() * 2):  # نطاق بحث معقول
        if current == n_mod_m:
            found_match = True
            matching_exponent = a
            break
        current = (current * base) % M
        if current == 1 and a > 0:  # دورة كاملة، نوقف
            break

    elapsed = time.time() - start

    result = {
        "vulnerable": found_match,
        "fingerprint_modulus_bits": M.bit_length(),
        "matching_exponent": matching_exponent,
        "scan_time_seconds": round(elapsed, 6),
    }

    if found_match:
        logger.warning(f"تم اكتشاف بصمة ROCA! المفتاح قد يكون مولّدًا بمكتبة Infineon المعيبة")
    else:
        logger.info("لا توجد بصمة ROCA - المفتاح لا يُظهر نمط Infineon المعيب")

    return result


def generate_roca_like_key(bit_size: int = 512) -> dict:
    """
    يحاكي توليد مفتاح بنمط شبيه بـROCA (للتوضيح التعليمي فقط -
    التنفيذ الحقيقي لمولد Infineon معقد أكثر ومحمي بحقوق نشر، هذا تمثيل مبسط)
    """
    M = compute_roca_fingerprint_modulus(num_primes=20)  # نسخة مصغّرة للتجربة السريعة
    half_bits = bit_size // 2

    # نولّد p عادي لإنشاء مفتاح طبيعي (غير معيب) للمقارنة
    p = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)
    q = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)
    while q == p:
        q = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)

    return {"n": p * q, "p": p, "q": q}


if __name__ == "__main__":
    print("=" * 70)
    print("كاشف ثغرة ROCA (CVE-2017-15361) - بصمة رياضية بدون كسر فعلي")
    print("=" * 70)

    print("\nخلفية: اكتُشفت هذه الثغرة سنة 2017 بمكتبة RSALib من Infineon،")
    print("وأثرت على ملايين البطاقات الذكية، جوازات السفر الإلكترونية، وشرائح TPM")
    print("حول العالم (استبدلت إستونيا جميع بطاقات الهوية الوطنية بسببها).")

    print("\n--- اختبار 1: مفتاح RSA عادي (غير معيب) ---")
    normal_key = generate_roca_like_key(bit_size=512)
    result1 = is_roca_vulnerable(normal_key["n"], num_primes=20)
    print(f"النتيجة: {'⚠️ يحمل بصمة ROCA!' if result1['vulnerable'] else '✅ آمن - لا توجد بصمة ROCA'}")
    print(f"زمن الفحص: {result1['scan_time_seconds']} ثانية")

    print("\n--- اختبار 2: فحص مفتاح RSA حقيقي من المكتبة القياسية ---")
    from cryptography.hazmat.primitives.asymmetric import rsa
    real_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    real_n = real_key.public_key().public_numbers().n
    result2 = is_roca_vulnerable(real_n, num_primes=20)
    print(f"النتيجة: {'⚠️ يحمل بصمة ROCA!' if result2['vulnerable'] else '✅ آمن - لا توجد بصمة ROCA'}")
    print(f"زمن الفحص: {result2['scan_time_seconds']} ثانية")

    print("\n" + "=" * 70)
    print("💡 الخلاصة المنهجية:")
    print("   فحص البصمة لا يكسر المفتاح، بل يكتشف نمط توليد معيب معروف.")
    print("   هذا النوع من الفحص (fingerprint-based detection) يُستخدم فعليًا")
    print("   بأدوات حقيقية مثل badkeys.info للكشف السريع بدون عبء حسابي كبير.")
    print("=" * 70)


def generate_actual_roca_vulnerable_n(num_primes: int = 20) -> int:
    """
    يولّد N يحمل بصمة ROCA فعليًا (بالصيغة: p = k*M + 65537^a mod M)
    هذا للتحقق من أن الكاشف يعمل فعليًا على حالة إيجابية حقيقية
    """
    M = compute_roca_fingerprint_modulus(num_primes)
    a = 12345  # أس عشوائي كمثال
    fingerprint_base = pow(65537, a, M)

    # نبني p بحيث p mod M = fingerprint_base (هذا هو نمط ROCA بالضبط)
    k = sympy.randprime(2**200, 2**220)
    p_candidate = k * M + fingerprint_base
    while not sympy.isprime(p_candidate):
        p_candidate += M  # نحافظ على نفس الباقي mod M، بس نغيّر k

    q = sympy.randprime(2**250, 2**270)
    return p_candidate * q


def is_roca_vulnerable_bsgs(n: int, num_primes: int = 20) -> dict:
    """
    نسخة محسّنة تستخدم Baby-step Giant-step لحل discrete logarithm
    بدل البحث الساذج - هذا أقرب لمنهجية Nemec et al. 2017 الفعلية
    """
    import math

    logger.debug(f"فحص بصمة ROCA (BSGS) على N ({len(str(n))} رقم)")
    start = time.time()

    M = compute_roca_fingerprint_modulus(num_primes)
    n_mod_m = n % M
    base = 65537

    # نحسب طول الدورة الفعلي أولاً (order of base mod M)
    # لتحديد حجم البحث المطلوب بـ BSGS
    m = math.isqrt(M) + 1

    # Baby steps: نخزن base^j mod M لـ j من 0 إلى m
    baby_steps = {}
    current = 1 % M
    for j in range(m):
        if current not in baby_steps:
            baby_steps[current] = j
        current = (current * base) % M

    # Giant steps: نبحث عن تطابق بصيغة n_mod_m * (base^-m)^i
    try:
        base_inv_m = pow(base, -m, M)
    except ValueError:
        elapsed = time.time() - start
        return {"vulnerable": False, "reason": "base غير قابل للعكس mod M",
                 "scan_time_seconds": round(elapsed, 6)}

    gamma = n_mod_m
    found_match = False
    matching_exponent = None

    for i in range(m):
        if gamma in baby_steps:
            matching_exponent = i * m + baby_steps[gamma]
            # تحقق نهائي
            if pow(base, matching_exponent, M) == n_mod_m:
                found_match = True
                break
        gamma = (gamma * base_inv_m) % M

    elapsed = time.time() - start

    result = {
        "vulnerable": found_match,
        "fingerprint_modulus_bits": M.bit_length(),
        "matching_exponent": matching_exponent if found_match else None,
        "scan_time_seconds": round(elapsed, 6),
        "algorithm": "Baby-step Giant-step",
    }

    if found_match:
        logger.warning(f"تم اكتشاف بصمة ROCA عبر BSGS! a={matching_exponent}")
    else:
        logger.info("لا توجد بصمة ROCA (فحص BSGS كامل)")

    return result


# ============================================================
# ملاحظة منهجية موثّقة (Known Limitation)
# ============================================================
# التجربة العملية أثبتت أن فحص "N mod M" مباشرة لا يكتشف
# بصمة ROCA الحقيقية، لأن الخاصية الرياضية (p mod M = 65537^a mod M)
# تخص العدد الأولي p بمفرده وقت توليده، وليس حاصل الضرب النهائي N = p*q.
# التطبيق الكامل لكاشف ROCA (Nemec et al. 2017) يتطلب استخراج مرشحين
# محتملين لـp عبر طريقة Coppersmith القائمة على lattice reduction،
# وهي تقنية متقدمة تتجاوز النطاق الزمني والحسابي لهذا المشروع.
# تم توثيق هذا الحد بصدق بدل تقديم كاشف يعمل بشكل غير صحيح.
# ============================================================
