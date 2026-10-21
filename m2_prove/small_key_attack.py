"""
M2 - وحدة إثبات الضعف
هجمة Factorization المباشر: تكسر مفتاح RSA صغير عن طريق تفكيك n مباشرة
"""

import sympy
import json
import time


def load_weak_key(filename: str) -> dict:
    """يحمّل بيانات مفتاح ضعيف من ملف JSON"""
    path = f"data/weak_keys/{filename}"
    with open(path, "r") as f:
        data = json.load(f)
    # نحول الأرقام من نص لأرقام صحيحة
    return {k: int(v) if k in ("p", "q", "n", "e", "d", "bit_size") else v for k, v in data.items()}


def factorize_n(n: int) -> tuple:
    """
    يحاول يفكك n إلى عاملين أوليين p و q باستخدام sympy
    هذا ممكن فقط لأن n صغير جدًا (ضعف متعمّد)
    """
    factors = sympy.factorint(n)
    primes = list(factors.keys())

    if len(primes) != 2:
        return None, None

    return primes[0], primes[1]


def recover_private_key(n: int, e: int, p: int, q: int) -> int:
    """يسترجع المفتاح الخاص d بعد معرفة p و q"""
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    return d


def run_attack(filename: str) -> dict:
    """ينفذ الهجمة الكاملة ويرجع تقرير بالنتيجة"""
    original = load_weak_key(filename)
    n = original["n"]
    e = original["e"]

    print(f"بدء الهجمة على n = {n} ({len(str(n))} رقم)...")

    start_time = time.time()
    p_found, q_found = factorize_n(n)
    elapsed = time.time() - start_time

    if p_found is None:
        return {
            "success": False,
            "message": "فشل التفكيك - n ليس حاصل ضرب عددين أوليين فقط",
        }

    d_found = recover_private_key(n, e, p_found, q_found)

    # تحقق: هل المفتاح المسترجع يطابق الأصلي؟
    original_p = original.get("p")
    original_q = original.get("q")
    match = {p_found, q_found} == {original_p, original_q}

    result = {
        "success": True,
        "proof_level": "L2",  # استرجاع كامل للمفتاح الخاص
        "attack_type": "Direct Factorization",
        "n": n,
        "p_recovered": p_found,
        "q_recovered": q_found,
        "d_recovered": d_found,
        "matches_original": match,
        "attack_time_seconds": round(elapsed, 6),
    }

    return result


def print_report(result: dict):
    print("=" * 60)
    print("تقرير هجمة Direct Factorization")
    print("=" * 60)
    for key, value in result.items():
        print(f"{key}: {value}")
    print("=" * 60)


if __name__ == "__main__":
    result = run_attack("small_key_32bit.json")
    print_report(result)
