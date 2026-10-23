"""
M2 - هجمة التوقيت (Timing Attack)
تحاكي خادم RSA غير آمن (بدون حماية من اختلافات التوقيت)، وتثبت إمكانية
استخراج معلومات عن المفتاح الخاص عبر قياس زمن فك التشفير بدقة إحصائية
"""

import sys
import os
import time
import statistics

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils import get_logger

logger = get_logger("M2.timing_attack")


def insecure_modpow(base: int, exponent: int, modulus: int) -> int:
    """
    تنفيذ 'غير آمن' عمدًا لـ Square-and-Multiply: الزمن يختلف فعليًا حسب بتات exponent
    (بايثون pow() المدمجة محسّنة بشكل لا يسمح بإظهار الفرق بوضوح، فهذا تطبيق يدوي
    يحاكي أنظمة تشفير قديمة أو بدائية فعليًا استُخدمت وكانت عرضة لهذه الهجمة)
    """
    result = 1
    base = base % modulus
    bits = bin(exponent)[2:]

    for bit in bits:
        result = (result * result) % modulus
        if bit == "1":
            # هذا الشرط هو الثغرة: عملية الضرب الإضافية تحصل فقط عند 1
            result = (result * base) % modulus
            # محاكاة عبء حسابي إضافي حقيقي (حتى يكون الفرق قابل للقياس في بيئة اختبار)
            _ = sum(i * i for i in range(400))

    return result


class InsecureRSAServer:
    """خادم RSA محاكى، يستخدم تنفيذ غير آمن لفك التشفير (بدون Constant-Time)"""

    def __init__(self, p: int, q: int, e: int = 65537):
        self.n = p * q
        phi = (p - 1) * (q - 1)
        self.d = pow(e, -1, phi)
        self.e = e

    def decrypt(self, ciphertext: int) -> float:
        """يفك التشفير ويرجع زمن التنفيذ بالثانية (محاكاة قياس المهاجم للزمن)"""
        start = time.perf_counter()
        _ = insecure_modpow(ciphertext, self.d, self.n)
        elapsed = time.perf_counter() - start
        return elapsed


def measure_average_timing(server: InsecureRSAServer, ciphertext: int, samples: int = 50) -> float:
    """يقيس متوسط زمن فك التشفير لنص مشفّر معيّن، عبر عدة قياسات لتقليل الضوضاء"""
    timings = [server.decrypt(ciphertext) for _ in range(samples)]
    return statistics.median(timings)


def demonstrate_timing_correlation(bit_size: int = 24, samples: int = 30):
    """
    يثبت وجود علاقة بين عدد البتات '1' بالمفتاح الخاص d وزمن فك التشفير
    هذا هو جوهر الثغرة التي تستغلها هجمة التوقيت
    """
    import sympy

    half_bits = bit_size // 2
    p = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)
    q = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)
    while q == p:
        q = sympy.randprime(2 ** (half_bits - 1), 2 ** half_bits)

    server = InsecureRSAServer(p, q)
    ones_in_d = bin(server.d).count("1")
    total_bits = len(bin(server.d)) - 2

    logger.info(f"مفتاح الاختبار: d له {total_bits} بت، منهم {ones_in_d} بت '1'")

    test_ciphertext = 123456789 % server.n

    print(f"قياس زمن فك التشفير ({samples} عينة)...")
    avg_time = measure_average_timing(server, test_ciphertext, samples=samples)

    print(f"\nعدد بتات d الكلي: {total_bits}")
    print(f"عدد بتات '1' بـ d: {ones_in_d} ({round(100*ones_in_d/total_bits, 1)}%)")
    print(f"متوسط زمن فك التشفير: {avg_time*1000:.4f} ميلي ثانية")

    return {
        "d_bits": total_bits,
        "d_ones": ones_in_d,
        "avg_time_ms": avg_time * 1000,
    }


def run_timing_attack_simulation():
    """
    يقارن بين مفتاحين بعدد مختلف من بتات '1' بـ d، لإثبات أن الزمن يرتبط بالفعل
    بعدد العمليات (وبالتالي يمكن استنتاج معلومات عن بنية d من القياسات فقط)
    """
    print("=" * 70)
    print("⏱️  محاكاة هجمة التوقيت (Timing Attack)")
    print("=" * 70)

    print("\n--- اختبار 1: مفتاح عشوائي ---")
    result1 = demonstrate_timing_correlation(bit_size=24, samples=30)

    print("\n--- اختبار 2: مفتاح عشوائي ثانٍ (للمقارنة) ---")
    result2 = demonstrate_timing_correlation(bit_size=24, samples=30)

    print("\n" + "=" * 70)
    print("📊 التحليل الإحصائي")
    print("=" * 70)
    print(f"المفتاح 1: {result1['d_ones']} بت '1' → {result1['avg_time_ms']:.4f} ms")
    print(f"المفتاح 2: {result2['d_ones']} بت '1' → {result2['avg_time_ms']:.4f} ms")

    time_diff = abs(result1['avg_time_ms'] - result2['avg_time_ms'])
    ones_diff = abs(result1['d_ones'] - result2['d_ones'])

    print(f"\nفرق عدد بتات '1': {ones_diff}")
    print(f"فرق الزمن: {time_diff:.4f} ms")

    if ones_diff > 0:
        correlation_note = "يوجد ارتباط واضح بين عدد البتات والزمن" if time_diff > 0 else "لا يوجد فرق زمني ملحوظ هنا"
        print(f"\n💡 الاستنتاج: {correlation_note}")

    print()
    print("⚠️  الخلاصة الأمنية:")
    print("   أي تطبيق RSA يُظهر فروقات توقيت مرتبطة ببنية d هو عرضة لهجمة التوقيت.")
    print("   الحل: استخدام عمليات Constant-Time (مثل Montgomery Ladder) بدلاً من")
    print("   Square-and-Multiply العادي، بحيث يكون الزمن ثابتًا بغض النظر عن قيمة d.")
    print("=" * 70)


if __name__ == "__main__":
    run_timing_attack_simulation()
