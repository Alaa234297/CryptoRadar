"""
M2 - Batch GCD (نفس الخوارزمية المستخدمة بورقة Heninger et al. 2012 "Mining Your Ps and Qs")
يفحص آلاف مفاتيح RSA بخطوة واحدة لاكتشاف أي مفتاحين يتشاركان عامل أولي مشترك
بدل GCD زوج-زوج (O(n^2))، نستخدم product tree + remainder tree => O(n log n)
"""

import sys
import os
import time
import math
import random

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils import get_logger

import sympy

logger = get_logger("M2.batch_gcd")


def build_product_tree(values: list) -> list:
    tree = [values]
    level = values
    while len(level) > 1:
        next_level = []
        for i in range(0, len(level), 2):
            if i + 1 < len(level):
                next_level.append(level[i] * level[i + 1])
            else:
                next_level.append(level[i])
        tree.append(next_level)
        level = next_level
    return tree


def build_remainder_tree(tree: list) -> list:
    remainders = [tree[-1][0]]

    for level_idx in range(len(tree) - 2, -1, -1):
        level = tree[level_idx]
        new_remainders = []
        for i, val in enumerate(level):
            parent_remainder = remainders[i // 2]
            new_remainders.append(parent_remainder % (val * val))
        remainders = new_remainders

    return remainders


def batch_gcd(moduli: list) -> list:
    n = len(moduli)
    if n < 2:
        return [1] * n

    tree = build_product_tree(moduli)
    remainders = build_remainder_tree(tree)

    results = []
    for i, modulus in enumerate(moduli):
        r = remainders[i] // modulus
        g = math.gcd(r, modulus)
        results.append(g)

    return results


def generate_test_dataset(total_keys: int = 2000, weak_ratio: float = 0.01, bit_size: int = 256):
    half_bits = bit_size // 2
    keys = []

    num_weak = max(2, int(total_keys * weak_ratio))

    logger.info(f"توليد {total_keys} مفتاح اختبار، منهم {num_weak} ضعيف (يتشاركون أوليات)")

    shared_primes = [sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits) for _ in range(num_weak // 3 + 1)]

    for i in range(total_keys):
        if i < num_weak:
            p = random.choice(shared_primes)
            q = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)
        else:
            p = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)
            q = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)
            while q == p:
                q = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)

        keys.append({"id": f"KEY-{i:05d}", "n": p * q, "p": p, "q": q, "is_intentionally_weak": i < num_weak})

    return keys


def run_batch_gcd_scan(total_keys: int = 2000, weak_ratio: float = 0.01):
    print("=" * 70)
    print(f"Batch GCD scan on {total_keys} RSA keys (Heninger et al. 2012 methodology)")
    print("=" * 70)

    dataset = generate_test_dataset(total_keys=total_keys, weak_ratio=weak_ratio)
    moduli = [k["n"] for k in dataset]

    print(f"\nStarting Batch GCD scan on {len(moduli)} keys...")
    start = time.time()
    gcd_results = batch_gcd(moduli)
    elapsed = time.time() - start

    vulnerable = []
    for i, g in enumerate(gcd_results):
        if g > 1:
            vulnerable.append({"id": dataset[i]["id"], "shared_factor": g, "n": dataset[i]["n"]})

    print(f"\nScan finished in {round(elapsed, 4)} seconds")
    print(f"Total keys scanned: {total_keys}")
    print(f"Vulnerable keys found: {len(vulnerable)}")
    print(f"Percentage: {round(100 * len(vulnerable) / total_keys, 3)}%")

    if vulnerable:
        print(f"\nSample vulnerable keys (first 5):")
        for v in vulnerable[:5]:
            print(f"  [{v['id']}] shared factor: {str(v['shared_factor'])[:40]}...")

    naive_pairs = total_keys * (total_keys - 1) // 2
    print(f"\nComparison: naive pairwise GCD would need {naive_pairs:,} comparisons")
    print(f"Batch GCD needed only {total_keys} final operations via product tree")
    print(f"This matches Heninger et al. (2012) methodology, which scanned 6M real keys")
    print(f"and found 64,000+ vulnerable keys using this exact technique")
    print("=" * 70)

    return {
        "total_keys": total_keys,
        "vulnerable_count": len(vulnerable),
        "vulnerable_percentage": round(100 * len(vulnerable) / total_keys, 3),
        "scan_time_seconds": round(elapsed, 4),
        "naive_comparisons_avoided": naive_pairs,
    }


if __name__ == "__main__":
    run_batch_gcd_scan(total_keys=2000, weak_ratio=0.01)
