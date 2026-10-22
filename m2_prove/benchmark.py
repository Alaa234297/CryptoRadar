"""
M2 - اختبار منحنى الصعوبة (نسخة محسّنة)
تجربة 1: تأثير "الفجوة" بين p و q على نجاح Fermat (بغض النظر عن حجم n)
تجربة 2: تأثير حجم n على نجاح Direct Factorization مع أوليات مستقلة عشوائية
"""

import sys
import os
import time
import sympy

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from attack_orchestrator import crack_rsa_key


def generate_close_primes(bit_size: int, gap: int):
    half_bits = bit_size // 2
    p = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)
    q = sympy.nextprime(p + gap)
    return p * q, p, q


def generate_independent_primes(bit_size: int):
    """أوليات مستقلة تمامًا عشوائيًا - بدون أي علاقة بينهم (التوليد السليم الحقيقي لـ RSA)"""
    half_bits = bit_size // 2
    p = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)
    q = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)
    while q == p:
        q = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)
    return p * q, p, q


def benchmark_gap_effect():
    """تجربة 1: نثبت n على حجم كبير (256 بت)، ونغيّر الفجوة بين p و q فقط"""
    print("=" * 70)
    print("📊 تجربة 1: تأثير الفجوة بين p و q (حجم n ثابت = 256 بت)")
    print("=" * 70)

    gaps = [10, 1000, 100000, 10**7, 10**9]
    for gap in gaps:
        n, p, q = generate_close_primes(256, gap)
        start = time.time()
        report = crack_rsa_key(n, e=65537)
        elapsed = time.time() - start
        status = "✅ انكسر" if report["cracked"] else "❌ صمد"
        print(f"  الفجوة = {gap:<12} → {status} خلال {round(elapsed, 6)} ثانية")

    print("\n💡 الاستنتاج: الفجوة الصغيرة بين p و q تكسر المفتاح بسرعة")
    print("   بغض النظر عن حجم n - هذا يثبت خطورة سوء توليد الأوليات تحديدًا")


def benchmark_independent_primes():
    """تجربة 2: أوليات مستقلة عشوائية حقيقية - اختبار Direct Factorization الفعلي"""
    print("\n" + "=" * 70)
    print("📊 تجربة 2: أوليات مستقلة عشوائيًا (التوليد السليم الحقيقي)")
    print("=" * 70)

    test_sizes = [16, 24, 32, 40, 48, 56, 64, 72, 80]
    results = []

    for bits in test_sizes:
        n, p, q = generate_independent_primes(bits)
        start = time.time()
        report = crack_rsa_key(n, e=65537)
        elapsed = time.time() - start
        success = report["cracked"]
        status = "✅ انكسر" if success else "❌ صمد"
        print(f"  {bits} بت (n: {len(str(n))} رقم) → {status} خلال {round(elapsed, 4)} ثانية")
        results.append({"bits": bits, "cracked": success, "time": elapsed})

        if elapsed > 10:
            print("  ⚠️ تجاوز الوقت المعقول - نوقف هنا")
            break

    last_cracked = max([r["bits"] for r in results if r["cracked"]], default=None)
    first_safe = min([r["bits"] for r in results if not r["cracked"]], default=None)

    print(f"\n💡 الاستنتاج: مع أوليات مستقلة عشوائيًا (التوليد الصحيح)،")
    if first_safe:
        print(f"   الحد العملي لـ Direct Factorization توقف عند ~{first_safe} بت")
    print(f"   هذا يوضح الفرق الجوهري بين RSA السليم (آمن حتى بأحجام صغيرة نسبيًا)")
    print(f"   وRSA سيئ التوليد (ينكسر فورًا بغض النظر عن الحجم)")


if __name__ == "__main__":
    benchmark_gap_effect()
    benchmark_independent_primes()
    print("\n" + "=" * 70)
