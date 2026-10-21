"""
M2 - وحدة إثبات الضعف
مولّد مفتاحين RSA يتشاركان نفس العدد الأولي p بالغلط (ضعف متعمّد لاختبار Common Factor Attack)
"""

import sympy
import json
import os


def generate_shared_prime_keys(bit_size: int = 64) -> dict:
    """
    يولّد مفتاحي RSA مختلفين لكن يتشاركان نفس p
    هذا سيناريو واقعي حصل بسبب ضعف مولّدات الأرقام العشوائية ببعض الأجهزة
    """
    half_bits = bit_size // 2

    shared_p = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)

    q1 = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)
    while q1 == shared_p:
        q1 = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)

    q2 = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)
    while q2 == shared_p or q2 == q1:
        q2 = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)

    e = 65537

    n1 = shared_p * q1
    phi1 = (shared_p - 1) * (q1 - 1)
    d1 = pow(e, -1, phi1)

    n2 = shared_p * q2
    phi2 = (shared_p - 1) * (q2 - 1)
    d2 = pow(e, -1, phi2)

    return {
        "type": "shared_prime",
        "bit_size": bit_size,
        "shared_p": shared_p,
        "key1": {"q": q1, "n": n1, "e": e, "d": d1},
        "key2": {"q": q2, "n": n2, "e": e, "d": d2},
    }


def save_weak_key(key_data: dict, filename: str):
    os.makedirs("data/weak_keys", exist_ok=True)
    path = f"data/weak_keys/{filename}"

    def serialize(obj):
        if isinstance(obj, dict):
            return {k: serialize(v) for k, v in obj.items()}
        if isinstance(obj, int):
            return str(obj)
        return obj

    with open(path, "w") as f:
        json.dump(serialize(key_data), f, indent=2)

    print(f"تم حفظ المفتاحين في: {path}")


if __name__ == "__main__":
    print("=" * 50)
    print("توليد مفتاحين RSA يتشاركان نفس p - 64 بت لكل مفتاح")
    print("=" * 50)

    keys = generate_shared_prime_keys(bit_size=64)

    print(f"shared_p = {keys['shared_p']}")
    print(f"المفتاح 1 -> n1 = {keys['key1']['n']}")
    print(f"المفتاح 2 -> n2 = {keys['key2']['n']}")

    save_weak_key(keys, "common_factor_64bit.json")
    print("=" * 50)
