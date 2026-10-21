"""
M2 - وحدة إثبات الضعف
هجمة Fermat Factorization: تكسر مفتاح RSA عندما يكون p و q قريبين من بعض
"""

import json
import time
import math


def load_weak_key(filename: str) -> dict:
    path = f"data/weak_keys/{filename}"
    with open(path, "r") as f:
        data = json.load(f)
    return {k: int(v) if k in ("p", "q", "n", "e", "d", "bit_size", "prime_difference") else v for k, v in data.items()}


def fermat_factorize(n: int, max_iterations: int = 1000000) -> tuple:
    a = math.isqrt(n) + 1
    iterations = 0

    while iterations < max_iterations:
        b_squared = a * a - n
        b = math.isqrt(b_squared)

        if b * b == b_squared:
            p = a + b
            q = a - b
            return p, q, iterations

        a += 1
        iterations += 1

    return None, None, iterations


def recover_private_key(n: int, e: int, p: int, q: int) -> int:
    phi = (p - 1) * (q - 1)
    d = pow(e, -1, phi)
    return d


def run_attack(filename: str) -> dict:
    original = load_weak_key(filename)
    n = original["n"]
    e = original["e"]

    print(f"بدء هجمة Fermat على n = {n} ({len(str(n))} رقم)...")

    start_time = time.time()
    p_found, q_found, iterations = fermat_factorize(n)
    elapsed = time.time() - start_time

    if p_found is None:
        return {
            "success": False,
            "message": f"فشلت الهجمة بعد {iterations} محاولة",
        }

    d_found = recover_private_key(n, e, p_found, q_found)

    original_p = original.get("p")
    original_q = original.get("q")
    match = {p_found, q_found} == {original_p, original_q}

    result = {
        "success": True,
        "proof_level": "L2",
        "attack_type": "Fermat Factorization",
        "n": n,
        "p_recovered": p_found,
        "q_recovered": q_found,
        "d_recovered": d_found,
        "matches_original": match,
        "iterations_needed": iterations,
        "attack_time_seconds": round(elapsed, 6),
    }

    return result


def print_report(result: dict):
    print("=" * 60)
    print("تقرير هجمة Fermat Factorization")
    print("=" * 60)
    for key, value in result.items():
        print(f"{key}: {value}")
    print("=" * 60)


if __name__ == "__main__":
    result = run_attack("close_primes_64bit.json")
    print_report(result)
