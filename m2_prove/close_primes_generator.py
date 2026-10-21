"""
M2 - وحدة إثبات الضعف
مولّد مفاتيح RSA بأوليات متقاربة (p و q قريبين من بعض) - ضعف متعمّد لاختبار Fermat Attack
"""

import sympy
import json
import os


def generate_close_primes_key(bit_size: int = 64) -> dict:
    """
    يولّد مفتاح RSA حيث p و q قريبين جدًا من بعض رياضيًا
    هذا يجعله عرضة لـ Fermat Factorization حتى لو n كبير
    """
    # نبدأ من عدد أولي عشوائي بحجم مناسب
    base = sympy.randprime(2 ** (bit_size // 2 - 1), 2 ** (bit_size // 2))

    p = base
    # نبحث عن أولي قريب جدًا من p (فرق بسيط)
    q = sympy.nextprime(p)
    # نزيد الفرق شوي عشان نضمن إنه مو نفس الرقم بالضبط، بس يبقى قريب
    while q == p:
        q = sympy.nextprime(q)

    n = p * q
    e = 65537
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)

    return {
        "type": "close_primes",
        "bit_size": bit_size,
        "p": p,
        "q": q,
        "n": n,
        "e": e,
        "d": d,
        "prime_difference": abs(p - q),
    }


def save_weak_key(key_data: dict, filename: str):
    os.makedirs("data/weak_keys", exist_ok=True)
    path = f"data/weak_keys/{filename}"
    serializable = {k: str(v) if isinstance(v, int) else v for k, v in key_data.items()}
    with open(path, "w") as f:
        json.dump(serializable, f, indent=2)
    print(f"تم حفظ المفتاح الضعيف في: {path}")


if __name__ == "__main__":
    print("=" * 50)
    print("توليد مفتاح RSA بأوليات متقاربة - 64 بت")
    print("=" * 50)

    key = generate_close_primes_key(bit_size=64)

    print(f"p = {key['p']}")
    print(f"q = {key['q']}")
    print(f"n = {key['n']}")
    print(f"الفرق بين p و q: {key['prime_difference']}")
    print(f"عدد أرقام n: {len(str(key['n']))}")

    save_weak_key(key, "close_primes_64bit.json")
    print("=" * 50)
