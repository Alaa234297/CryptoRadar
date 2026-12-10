"""
evaluation_report.py — تقييم علمي فعلي لمحرك هجمات RSA
يولّد N مفتاح من كل نوع ضعف، يجرب الهجوم المناسب، ويقيس النجاح والزمن.
النتيجة: جدول حقيقي صالح للتقرير النهائي.
"""
import math
import random
import time
import secrets
import json
from pathlib import Path


# ========== أدوات الأعداد الأولية ==========
def is_probable_prime(n: int, k: int = 16) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def next_prime(n: int) -> int:
    if n % 2 == 0:
        n += 1
    while not is_probable_prime(n):
        n += 2
    return n


def gen_prime(bits: int) -> int:
    while True:
        cand = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if is_probable_prime(cand):
            return cand


# ========== مولّدات المفاتيح الضعيفة ==========
def gen_fermat_weak(bits=512):
    half = bits // 2
    p = gen_prime(half)
    gap = secrets.randbelow(1 << 12) + 32
    q = next_prime(p + gap)
    n = p * q
    e = 65537
    return {"n": n, "e": e, "p": p, "q": q, "bits": n.bit_length()}


def gen_wiener_weak(bits=512):
    half = bits // 2
    while True:
        p, q = gen_prime(half), gen_prime(half)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        max_d = max(17, int(math.isqrt(math.isqrt(n))) // 4)
        d = secrets.randbelow(max_d - 5) + 5
        if d % 2 == 1 and math.gcd(d, phi) == 1:
            e = pow(d, -1, phi)
            return {"n": n, "e": e, "p": p, "q": q, "d": d, "bits": n.bit_length()}


def gen_common_factor_pair(bits=512):
    half = bits // 2
    shared_p = gen_prime(half)
    q1, q2 = gen_prime(half), gen_prime(half)
    return {
        "n1": shared_p * q1, "n2": shared_p * q2,
        "shared_p": shared_p, "e": 65537, "bits": (shared_p * q1).bit_length()
    }


def gen_small_e_weak(bits=512):
    half = bits // 2
    p, q = gen_prime(half), gen_prime(half)
    return {"n": p * q, "e": 3, "p": p, "q": q, "bits": (p * q).bit_length()}


def gen_safe_key(bits=2048):
    half = bits // 2
    p, q = gen_prime(half), gen_prime(half)
    while p == q:
        q = gen_prime(half)
    return {"n": p * q, "e": 65537, "p": p, "q": q, "bits": (p * q).bit_length()}


# ========== الهجمات (نفس منطق مشروعك) ==========
def fermat_attack(n, max_steps=200000):
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_steps):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if p > 1 and p * q == n:
                return p, q
        a += 1
    return None


def wiener_attack(e, n):
    cf, num, den = [], e, n
    while den:
        q = num // den
        cf.append(q)
        num, den = den, num % den
    p0, p1, q0, q1 = 1, cf[0], 0, 1
    for a in cf[1:]:
        p0, p1 = p1, a * p1 + p0
        q0, q1 = q1, a * q1 + q0
        k, d = p1, q1
        if k == 0 or d % 2 == 0 or (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        b = n - phi + 1
        disc = b * b - 4 * n
        if disc >= 0:
            sq = math.isqrt(disc)
            if sq * sq == disc and (b + sq) % 2 == 0:
                p, q = (b + sq) // 2, (b - sq) // 2
                if p * q == n and p > 1 and q > 1:
                    return p, q, d
    return None


def common_factor_attack(n1, n2):
    g = math.gcd(n1, n2)
    return g if 1 < g < n1 else None


def small_e_attack(n, e, m_int):
    c = pow(m_int, e, n)
    root = round(c ** (1 / e))
    for cand in (root - 1, root, root + 1):
        if cand ** e == c:
            return cand
    return None


# ========== محرك التقييم ==========
def run_evaluation(samples_per_type=25):
    results = {
        "Fermat Factorization": {"total": 0, "success": 0, "times_ms": []},
        "Wiener Attack": {"total": 0, "success": 0, "times_ms": []},
        "Common Factor (GCD)": {"total": 0, "success": 0, "times_ms": []},
        "Small Exponent (e=3)": {"total": 0, "success": 0, "times_ms": []},
        "Control: Safe 2048-bit Key": {"total": 0, "success": 0, "times_ms": []},
    }

    print(f"[*] بدء التقييم: {samples_per_type} عينة لكل نوع...\n")

    # --- Fermat ---
    for i in range(samples_per_type):
        key = gen_fermat_weak()
        t0 = time.perf_counter()
        res = fermat_attack(key["n"])
        dt = (time.perf_counter() - t0) * 1000
        results["Fermat Factorization"]["total"] += 1
        results["Fermat Factorization"]["times_ms"].append(dt)
        if res and res[0] * res[1] == key["n"]:
            results["Fermat Factorization"]["success"] += 1
        print(f"  Fermat {i+1}/{samples_per_type}: {'✅' if res else '❌'} ({dt:.2f}ms)")

    # --- Wiener ---
    for i in range(samples_per_type):
        key = gen_wiener_weak()
        t0 = time.perf_counter()
        res = wiener_attack(key["e"], key["n"])
        dt = (time.perf_counter() - t0) * 1000
        results["Wiener Attack"]["total"] += 1
        results["Wiener Attack"]["times_ms"].append(dt)
        if res and res[2] == key["d"]:
            results["Wiener Attack"]["success"] += 1
        print(f"  Wiener {i+1}/{samples_per_type}: {'✅' if res else '❌'} ({dt:.2f}ms)")

    # --- Common Factor ---
    for i in range(samples_per_type):
        pair = gen_common_factor_pair()
        t0 = time.perf_counter()
        res = common_factor_attack(pair["n1"], pair["n2"])
        dt = (time.perf_counter() - t0) * 1000
        results["Common Factor (GCD)"]["total"] += 1
        results["Common Factor (GCD)"]["times_ms"].append(dt)
        if res == pair["shared_p"]:
            results["Common Factor (GCD)"]["success"] += 1
        print(f"  CommonFactor {i+1}/{samples_per_type}: {'✅' if res else '❌'} ({dt:.2f}ms)")

    # --- Small e ---
    for i in range(samples_per_type):
        key = gen_small_e_weak()
        msg = secrets.randbits(64)  # رسالة قصيرة عمداً
        t0 = time.perf_counter()
        res = small_e_attack(key["n"], key["e"], msg)
        dt = (time.perf_counter() - t0) * 1000
        results["Small Exponent (e=3)"]["total"] += 1
        results["Small Exponent (e=3)"]["times_ms"].append(dt)
        if res == msg:
            results["Small Exponent (e=3)"]["success"] += 1
        print(f"  SmallE {i+1}/{samples_per_type}: {'✅' if res else '❌'} ({dt:.2f}ms)")

    # --- Control group: safe keys should NOT break ---
    for i in range(min(5, samples_per_type)):  # أقل عدد لأنها بطيئة
        key = gen_safe_key()
        t0 = time.perf_counter()
        res = fermat_attack(key["n"], max_steps=50000)
        dt = (time.perf_counter() - t0) * 1000
        results["Control: Safe 2048-bit Key"]["total"] += 1
        results["Control: Safe 2048-bit Key"]["times_ms"].append(dt)
        if res:
            results["Control: Safe 2048-bit Key"]["success"] += 1  # هذا يجب أن يكون 0!
        print(f"  Safe2048 {i+1}: {'⚠️ كُسر (خطأ!)' if res else '🛡️ صمد كما متوقع'} ({dt:.2f}ms)")

    return results


def print_final_table(results):
    print("\n" + "=" * 78)
    print(" النتائج النهائية — تقرير التقييم العلمي")
    print("=" * 78)
    print(f"{'الهجوم':<32}{'النجاح':<12}{'النسبة':<10}{'متوسط الزمن':<15}")
    print("-" * 78)
    for name, data in results.items():
        total, success = data["total"], data["success"]
        rate = (success / total * 100) if total else 0
        avg_time = sum(data["times_ms"]) / len(data["times_ms"]) if data["times_ms"] else 0
        print(f"{name:<32}{success}/{total:<10}{rate:>6.1f}%{avg_time:>13.3f}ms")
    print("=" * 78)

    out = {k: {"total": v["total"], "success": v["success"],
               "success_rate_pct": round(v["success"] / v["total"] * 100, 2) if v["total"] else 0,
               "avg_time_ms": round(sum(v["times_ms"]) / len(v["times_ms"]), 3) if v["times_ms"] else 0}
          for k, v in results.items()}

    out_path = Path("data/evaluation_results.json")
    out_path.parent.mkdir(exist_ok=True)
    out_path.write_text(json.dumps(out, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"\n[+] حُفظت النتائج بصيغة JSON في: {out_path}")


if __name__ == "__main__":
    results = run_evaluation(samples_per_type=25)
    print_final_table(results)

