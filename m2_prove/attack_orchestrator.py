"""
M2 - محرك الهجوم الموحّد (Attack Orchestrator)
ياخذ أي مفتاح RSA (N, e) ويجرب عليه كل الهجمات المتاحة تلقائيًا
يدعم أيضًا فحص مفتاحين مع بعض لاكتشاف Common Factor
"""

import math
import time
import sympy


MAX_FACTORIZATION_DIGITS = 25   # حد أمان - نتجنب تجميد النظام على أرقام ضخمة
MAX_FERMAT_ITERATIONS = 2_000_000


def try_direct_factorization(n: int, time_budget: float = 5.0) -> dict:
    """يحاول تفكيك n مباشرة - فعّال فقط مع أرقام صغيرة (أقل من ~25 رقم)"""
    if len(str(n)) > MAX_FACTORIZATION_DIGITS:
        return {"attempted": False, "reason": "n كبير جدًا - غير عملي بالتفكيك المباشر"}

    start = time.time()
    try:
        factors = sympy.factorint(n, limit=10**7)
        elapsed = time.time() - start
        primes = list(factors.keys())
        if len(primes) == 2:
            return {
                "attempted": True, "success": True, "attack": "Direct Factorization",
                "p": primes[0], "q": primes[1], "time_seconds": round(elapsed, 6),
            }
        return {"attempted": True, "success": False, "attack": "Direct Factorization",
                 "reason": "n ليس حاصل ضرب عددين أوليين فقط", "time_seconds": round(elapsed, 6)}
    except Exception as e:
        return {"attempted": True, "success": False, "attack": "Direct Factorization", "reason": str(e)}


def try_fermat(n: int, max_iterations: int = MAX_FERMAT_ITERATIONS) -> dict:
    """يحاول Fermat Factorization - فعّال عندما p و q قريبين من بعض"""
    start = time.time()
    a = math.isqrt(n) + 1
    iterations = 0

    while iterations < max_iterations:
        b_squared = a * a - n
        b = math.isqrt(b_squared)
        if b * b == b_squared:
            elapsed = time.time() - start
            p, q = a + b, a - b
            return {
                "attempted": True, "success": True, "attack": "Fermat Factorization",
                "p": p, "q": q, "iterations": iterations, "time_seconds": round(elapsed, 6),
            }
        a += 1
        iterations += 1

    elapsed = time.time() - start
    return {"attempted": True, "success": False, "attack": "Fermat Factorization",
             "reason": f"فشل بعد {max_iterations} محاولة - الأوليات ليست قريبة", "time_seconds": round(elapsed, 6)}


def try_common_factor(n1: int, n2: int) -> dict:
    """يحاول Common Factor Attack بين مفتاحين - فعّال إذا يتشاركان نفس العامل الأولي"""
    start = time.time()
    factor = math.gcd(n1, n2)
    elapsed = time.time() - start

    if factor == 1:
        return {"attempted": True, "success": False, "attack": "Common Factor (GCD)",
                 "reason": "لا يوجد عامل مشترك بين المفتاحين", "time_seconds": round(elapsed, 6)}

    return {
        "attempted": True, "success": True, "attack": "Common Factor (GCD)",
        "shared_factor": factor, "q1": n1 // factor, "q2": n2 // factor,
        "time_seconds": round(elapsed, 6),
    }


def recover_private_key(n: int, e: int, p: int, q: int) -> int:
    phi = (p - 1) * (q - 1)
    return pow(e, -1, phi)


def crack_rsa_key(n: int, e: int = 65537, second_n: int = None) -> dict:
    """
    الدالة الرئيسية: تجرب كل الهجمات الممكنة على مفتاح RSA وترجع أفضل نتيجة
    """
    report = {
        "n": n,
        "e": e,
        "n_digits": len(str(n)),
        "n_bits": n.bit_length(),
        "attempts": [],
        "cracked": False,
    }

    # محاولة 1: Direct Factorization
    result1 = try_direct_factorization(n)
    report["attempts"].append(result1)
    if result1.get("success"):
        p, q = result1["p"], result1["q"]
        d = recover_private_key(n, e, p, q)
        report["cracked"] = True
        report["winning_attack"] = "Direct Factorization"
        report["p"], report["q"], report["d"] = p, q, d
        return report

    # محاولة 2: Fermat (فقط إذا n مش أكبر من حد معقول للتجربة بوقت قصير)
    if n.bit_length() <= 128:
        result2 = try_fermat(n)
        report["attempts"].append(result2)
        if result2.get("success"):
            p, q = result2["p"], result2["q"]
            d = recover_private_key(n, e, p, q)
            report["cracked"] = True
            report["winning_attack"] = "Fermat Factorization"
            report["p"], report["q"], report["d"] = p, q, d
            return report
    else:
        report["attempts"].append({"attempted": False, "attack": "Fermat Factorization",
                                     "reason": "n كبير جدًا - الهجمة غير عملية بوقت معقول"})

    # محاولة 3: Common Factor (فقط إذا أُعطي مفتاح ثاني)
    if second_n:
        result3 = try_common_factor(n, second_n)
        report["attempts"].append(result3)
        if result3.get("success"):
            p = result3["shared_factor"]
            q = result3["q1"]
            d = recover_private_key(n, e, p, q)
            report["cracked"] = True
            report["winning_attack"] = "Common Factor (GCD)"
            report["p"], report["q"], report["d"] = p, q, d
            return report

    report["winning_attack"] = None
    report["conclusion"] = "فشلت كل الهجمات المتاحة - المفتاح يبدو آمنًا ضد هذه الفئة من الهجمات"
    return report


def print_report(report: dict):
    print("=" * 70)
    print(f"🔓 محرك الهجوم الموحّد - فحص مفتاح RSA")
    print("=" * 70)
    print(f"n = {str(report['n'])[:60]}{'...' if len(str(report['n'])) > 60 else ''}")
    print(f"حجم n: {report['n_bits']} بت ({report['n_digits']} رقم)")
    print(f"e = {report['e']}")
    print()
    print("محاولات الهجوم:")
    for attempt in report["attempts"]:
        status = "✅ نجحت" if attempt.get("success") else ("⏭️ لم تُجرّب" if not attempt.get("attempted") else "❌ فشلت")
        print(f"  [{attempt.get('attack', 'N/A')}] {status}")
        if attempt.get("reason"):
            print(f"      السبب: {attempt['reason']}")
        if attempt.get("time_seconds") is not None:
            print(f"      الوقت: {attempt['time_seconds']} ثانية")

    print()
    if report["cracked"]:
        print(f"🔓 النتيجة: تم كسر المفتاح بنجاح باستخدام {report['winning_attack']}")
        print(f"   p = {report['p']}")
        print(f"   q = {report['q']}")
        print(f"   d (المفتاح الخاص) = {str(report['d'])[:60]}...")
    else:
        print(f"🔒 النتيجة: {report['conclusion']}")
    print("=" * 70)


if __name__ == "__main__":
    print("اختبار 1: مفتاح صغير (من weak_key_generator)")
    weak_n = 1947340427  # نفس المفتاح من الاختبار السابق
    report1 = crack_rsa_key(weak_n, e=65537)
    print_report(report1)

    print("\nاختبار 2: مفتاح RSA سليم وقوي (2048 بت حقيقي)")
    from cryptography.hazmat.primitives.asymmetric import rsa
    strong_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    strong_n = strong_key.public_key().public_numbers().n
    report2 = crack_rsa_key(strong_n, e=65537)
    print_report(report2)
