"""
M2 - هجمة Wiener الحقيقية
تكسر RSA عندما يكون المفتاح الخاص d صغير جدًا، باستخدام الكسور المستمرة
"""

import sys
import os
import time
import json

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils import get_logger, AttackError

logger = get_logger("M2.wiener_attack")


def continued_fraction(numerator: int, denominator: int) -> list:
    """يحسب تمثيل الكسر المستمر لـ numerator/denominator"""
    cf = []
    while denominator:
        q = numerator // denominator
        cf.append(q)
        numerator, denominator = denominator, numerator - q * denominator
    return cf


def convergents(cf: list) -> list:
    """يحسب كل المقاربات (convergents) من الكسر المستمر"""
    convs = []
    for i in range(len(cf)):
        num, den = cf[i], 1
        for j in range(i - 1, -1, -1):
            num, den = cf[j] * num + den, num
        convs.append((num, den))
    return convs


def is_perfect_square(n: int) -> bool:
    if n < 0:
        return False
    r = int(n ** 0.5)
    return r * r == n or (r + 1) * (r + 1) == n


def integer_sqrt(n: int) -> int:
    """جذر تربيعي صحيح دقيق (بدون أخطاء تقريب بالأعداد الكبيرة)"""
    if n < 0:
        return -1
    x = n
    y = (x + 1) // 2
    while y < x:
        x = y
        y = (x + n // x) // 2
    return x


def wiener_attack(n: int, e: int) -> dict:
    """
    ينفذ هجمة Wiener الكاملة على مفتاح RSA (n, e)
    يرجع (p, q, d) عند النجاح، أو يفشل برسالة واضحة
    """
    logger.debug(f"بدء هجمة Wiener على n={str(n)[:30]}..., e={e}")
    start = time.time()

    cf = continued_fraction(e, n)
    convs = convergents(cf)

    for (k, d_candidate) in convs:
        if k == 0:
            continue

        # نتحقق: هل d_candidate هو المفتاح الخاص الصحيح؟
        if (e * d_candidate - 1) % k != 0:
            continue

        phi_candidate = (e * d_candidate - 1) // k
        if phi_candidate <= 0:
            continue

        # نحل المعادلة التربيعية: x^2 - (n - phi + 1)x + n = 0
        b = n - phi_candidate + 1
        discriminant = b * b - 4 * n

        if discriminant < 0:
            continue

        sqrt_disc = integer_sqrt(discriminant)
        if sqrt_disc * sqrt_disc != discriminant:
            continue

        p_candidate = (b + sqrt_disc) // 2
        q_candidate = (b - sqrt_disc) // 2

        if p_candidate * q_candidate == n:
            elapsed = time.time() - start
            logger.info(f"هجمة Wiener نجحت! d={d_candidate} خلال {round(elapsed, 6)} ثانية")
            return {
                "success": True,
                "attack": "Wiener Attack",
                "p": p_candidate,
                "q": q_candidate,
                "d": d_candidate,
                "time_seconds": round(elapsed, 6),
                "convergents_tried": len(convs),
            }

    elapsed = time.time() - start
    logger.info(f"هجمة Wiener فشلت بعد فحص {len(convs)} مقاربة خلال {round(elapsed, 6)} ثانية")
    return {
        "success": False,
        "attack": "Wiener Attack",
        "reason": "d ليس صغيرًا بما يكفي لنجاح الهجمة (المفتاح آمن ضد Wiener)",
        "time_seconds": round(elapsed, 6),
        "convergents_tried": len(convs),
    }


def generate_wiener_vulnerable_key(bit_size: int = 1024) -> dict:
    """
    يولّد مفتاح RSA عرضة لهجمة Wiener عمدًا: d صغير جدًا بالمقارنة مع n
    هذا سيناريو واقعي حصل بأنظمة حقيقية حاولت تسريع فك التشفير باختيار d صغير بالخطأ
    """
    import sympy

    half_bits = bit_size // 2
    p = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)
    q = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)
    while q == p:
        q = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)

    n = p * q
    phi = (p - 1) * (q - 1)

    # d صغير عمدًا (أصغر من الجذر الرابع لـ n تقريبًا) - هذا هو الضعف
    d_bit_size = bit_size // 4 - 2
    d = sympy.randprime(2 ** (d_bit_size - 1), 2 ** d_bit_size)

    while True:
        try:
            e = pow(d, -1, phi)
            break
        except ValueError:
            d = sympy.nextprime(d)

    return {"n": n, "e": e, "d": d, "p": p, "q": q, "bit_size": bit_size}


if __name__ == "__main__":
    print("=" * 70)
    print("🔓 اختبار هجمة Wiener الحقيقية")
    print("=" * 70)

    print("\nتوليد مفتاح 1024 بت بـ d صغير عمدًا (ضعف واقعي)...")
    vuln_key = generate_wiener_vulnerable_key(bit_size=1024)
    print(f"n: {str(vuln_key['n'])[:50]}... ({len(str(vuln_key['n']))} رقم)")
    print(f"e: {str(vuln_key['e'])[:50]}...")
    print(f"d الحقيقي (للمقارنة فقط): {vuln_key['d']}")

    print("\nتنفيذ هجمة Wiener...")
    result = wiener_attack(vuln_key["n"], vuln_key["e"])

    print("\n" + "=" * 70)
    if result["success"]:
        print(f"🔓 نجحت الهجمة! d المسترجع = {result['d']}")
        print(f"هل يطابق d الحقيقي؟ {result['d'] == vuln_key['d']}")
        print(f"عدد المقاربات المفحوصة: {result['convergents_tried']}")
        print(f"الوقت: {result['time_seconds']} ثانية")
    else:
        print(f"🔒 فشلت الهجمة: {result['reason']}")
    print("=" * 70)

    print("\n\nاختبار مقارن: مفتاح RSA عادي وسليم (d عشوائي كبير)")
    from cryptography.hazmat.primitives.asymmetric import rsa
    normal_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    normal_n = normal_key.public_key().public_numbers().n
    normal_e = normal_key.public_key().public_numbers().e

    result2 = wiener_attack(normal_n, normal_e)
    print("=" * 70)
    if result2["success"]:
        print(f"🔓 نجحت الهجمة بشكل غير متوقع!")
    else:
        print(f"🔒 فشلت كما متوقع: {result2['reason']}")
        print(f"الوقت: {result2['time_seconds']} ثانية")
    print("=" * 70)
