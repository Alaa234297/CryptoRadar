"""
M2 - وحدة إثبات الضعف
مولّد مفاتيح RSA ضعيفة عمدًا، للاستخدام داخل المختبر فقط
المبدأ الأخلاقي: كل المفاتيح هنا من توليدنا نحن فقط للاختبار، وليست مفاتيح حقيقية لأي طرف ثالث
"""

import sympy
import json
import os


def generate_small_key(bit_size: int = 32) -> dict:
    half_bits = bit_size // 2

    p = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)
    q = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)

    while p == q:
        q = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)

    n = p * q
    e = 65537
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)

    return {
        "type": "small_key",
        "bit_size": bit_size,
        "p": p,
        "q": q,
        "n": n,
        "e": e,
        "d": d,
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
    print("توليد مفتاح RSA صغير (ضعيف عمدًا) - 32 بت")
    print("=" * 50)

    key = generate_small_key(bit_size=32)

    print(f"p = {key['p']}")
    print(f"q = {key['q']}")
    print(f"n = {key['n']}")
    print(f"e = {key['e']}")
    print(f"d = {key['d']}")
    print(f"عدد أرقام n: {len(str(key['n']))}")

    save_weak_key(key, "small_key_32bit.json")
    print("=" * 50)
