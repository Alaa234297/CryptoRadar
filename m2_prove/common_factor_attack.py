"""
M2 - وحدة إثبات الضعف
هجمة Common Factor: تكسر مفتاحين RSA يتشاركان نفس العدد الأولي p باستخدام GCD
"""

import json
import time
import math


def load_weak_keys(filename: str) -> dict:
    path = f"data/weak_keys/{filename}"
    with open(path, "r") as f:
        data = json.load(f)

    data["shared_p"] = int(data["shared_p"])
    for key_name in ("key1", "key2"):
        for field in ("q", "n", "e", "d"):
            data[key_name][field] = int(data[key_name][field])

    return data


def common_factor_attack(n1: int, n2: int) -> int:
    """يحسب GCD بين n1 و n2 - إذا كانا يتشاركان عامل مشترك، النتيجة هي ذاك العامل"""
    return math.gcd(n1, n2)


def recover_private_key(n: int, e: int, p: int, q: int) -> int:
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    return d


def run_attack(filename: str) -> dict:
    original = load_weak_keys(filename)
    n1 = original["key1"]["n"]
    n2 = original["key2"]["n"]
    e = original["key1"]["e"]

    print(f"بدء هجمة Common Factor على مفتاحين...")
    print(f"n1 = {n1}")
    print(f"n2 = {n2}")

    start_time = time.time()
    shared_factor = common_factor_attack(n1, n2)
    elapsed = time.time() - start_time

    if shared_factor == 1:
        return {
            "success": False,
            "message": "لا يوجد عامل مشترك بين المفتاحين - غير عرضة لهذه الهجمة",
        }

    # استرجاع q1 و q2 من خلال قسمة n على العامل المشترك
    q1_recovered = n1 // shared_factor
    q2_recovered = n2 // shared_factor

    d1_recovered = recover_private_key(n1, e, shared_factor, q1_recovered)
    d2_recovered = recover_private_key(n2, e, shared_factor, q2_recovered)

    original_p = original["shared_p"]
    match = shared_factor == original_p

    result = {
        "success": True,
        "proof_level": "L2",
        "attack_type": "Common Factor (GCD)",
        "shared_factor_recovered": shared_factor,
        "matches_original_p": match,
        "key1_d_recovered": d1_recovered,
        "key2_d_recovered": d2_recovered,
        "keys_broken": 2,
        "attack_time_seconds": round(elapsed, 6),
    }

    return result


def print_report(result: dict):
    print("=" * 60)
    print("تقرير هجمة Common Factor Attack")
    print("=" * 60)
    for key, value in result.items():
        print(f"{key}: {value}")
    print("=" * 60)


if __name__ == "__main__":
    result = run_attack("common_factor_64bit.json")
    print_report(result)
