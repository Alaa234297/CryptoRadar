"""
M2 - هجمة Håstad Broadcast
تسترجع رسالة أصلية بدون أي مفتاح خاص، عندما تُرسل نفس الرسالة لعدة مستلمين
بنفس e الصغير (عادة e=3)، باستخدام نظرية الباقي الصيني (CRT)
"""

import sys
import os
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils import get_logger

import sympy

logger = get_logger("M2.hastad_attack")


def generate_broadcast_scenario(message: int, e: int = 3, bit_size: int = 256):
    """
    يولّد سيناريو Håstad: نفس الرسالة مشفّرة لـe مستلمين مختلفين بمفاتيح مختلفة تمامًا
    """
    half_bits = bit_size // 2
    recipients = []

    for i in range(e):
        p = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)
        q = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)
        while q == p:
            q = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)

        n = p * q
        if message >= n:
            raise ValueError(f"الرسالة أكبر من n للمستلم {i} - قلل حجم الرسالة أو زِد bit_size")

        ciphertext = pow(message, e, n)
        recipients.append({"n": n, "ciphertext": ciphertext})

    return recipients


def chinese_remainder_theorem(remainders: list, moduli: list) -> int:
    """يحل نظام التطابقات باستخدام نظرية الباقي الصيني"""
    total = 0
    product = 1
    for m in moduli:
        product *= m

    for r_i, m_i in zip(remainders, moduli):
        p_i = product // m_i
        inv = pow(p_i, -1, m_i)
        total += r_i * inv * p_i

    return total % product


def integer_nth_root(value: int, n: int) -> int:
    """جذر n-تكعيبي صحيح دقيق (للأعداد الكبيرة)"""
    if value < 0:
        return -1
    low, high = 0, value
    while low < high:
        mid = (low + high + 1) // 2
        if mid ** n <= value:
            low = mid
        else:
            high = mid - 1
    return low


def hastad_attack(recipients: list, e: int = 3) -> dict:
    """
    ينفذ هجمة Håstad الكاملة: يحل CRT ثم يأخذ الجذر e-تكعيبي الصحيح
    """
    logger.debug(f"بدء هجمة Håstad على {len(recipients)} مستلم، e={e}")
    start = time.time()

    remainders = [r["ciphertext"] for r in recipients]
    moduli = [r["n"] for r in recipients]

    crt_result = chinese_remainder_theorem(remainders, moduli)
    recovered_message = integer_nth_root(crt_result, e)

    is_exact = recovered_message ** e == crt_result
    elapsed = time.time() - start

    if is_exact:
        logger.info(f"هجمة Håstad نجحت! الرسالة المسترجعة خلال {round(elapsed, 6)} ثانية")
    else:
        logger.info(f"هجمة Håstad فشلت - الجذر ليس دقيقًا (ربما وُجد حشو Padding)")

    return {
        "success": is_exact,
        "attack": "Håstad Broadcast Attack",
        "recovered_message": recovered_message if is_exact else None,
        "recipients_used": len(recipients),
        "time_seconds": round(elapsed, 6),
    }


if __name__ == "__main__":
    print("=" * 70)
    print("هجمة Håstad Broadcast - بدون حشو (بدون Padding)")
    print("=" * 70)

    secret_message = 123456789012345
    e = 3

    print(f"\nالرسالة السرية الأصلية: {secret_message}")
    print(f"توليد سيناريو: نفس الرسالة مرسلة لـ{e} مستلمين مختلفين (e={e})...")

    recipients = generate_broadcast_scenario(secret_message, e=e, bit_size=256)
    for i, r in enumerate(recipients):
        print(f"  مستلم {i+1}: n={str(r['n'])[:30]}..., ciphertext={str(r['ciphertext'])[:30]}...")

    print(f"\nتنفيذ هجمة Håstad (بدون أي مفتاح خاص)...")
    result = hastad_attack(recipients, e=e)

    print("\n" + "=" * 70)
    if result["success"]:
        print(f"نجحت الهجمة! الرسالة المسترجعة: {result['recovered_message']}")
        print(f"هل تطابق الأصلية؟ {result['recovered_message'] == secret_message}")
    else:
        print("فشلت الهجمة")
    print(f"الوقت: {result['time_seconds']} ثانية")
    print("=" * 70)

    print("\n\nاختبار مقارن: e=65537 (المعيار الحديث) - لازم تفشل الهجمة تمامًا")
    print("(لأن 65537 مستلم مختلف غير عملي، هذا يثبت لماذا e الكبير أكثر أمانًا)")
    print("=" * 70)
