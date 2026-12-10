import cmath
import math
import random
from fractions import Fraction

def apply_iqft(statevector):
    """
    تطبيق تحويل فورييه الكمومي العكسي (Inverse Quantum Fourier Transform)
    عبر ضرب متجه الحالة بالمصفوفة الوحدوية العقدية F_dagger
    """
    M = len(statevector)
    output = [0j] * M
    norm = 1.0 / math.sqrt(M)
    for k in range(M):
        acc = 0j
        for j in range(M):
            angle = -2.0 * math.pi * j * k / M
            acc += statevector[j] * cmath.exp(1j * angle)
        output[k] = acc * norm
    return output

def quantum_circuit_shor_n15(a=7, num_counting_qubits=4):
    """
    محاكاة دائرة كمومية حقيقية لخوارزمية Shor لتفكيك N = 15:
    1. وضع سجل العد في حالة تراكب كمومي (Superposition) عبر بوابات Hadamard.
    2. تطبيق أوراكل الرفع الأسي المعياري f(x) = a^x mod 15.
    3. انهيار سجل العمل (Work Register Collapse) وترك سجل العد في حالة تشابك دوري.
    4. تطبيق IQFT لاستخراج التردد (Phase Estimation) ثم الكسور المستمرة.
    """
    N = 15
    M = 1 << num_counting_qubits  # 2^t = 16 حالة تراكب

    print(f"[*] تهيئة {num_counting_qubits} كيوبت في حالة تراكب كمومي (H^{num_counting_qubits}|0>)...")
    # الخطوة 1 و 2: حساب الأزواج المتشابكة |x>|a^x mod N>
    entangled_states = [(x, pow(a, x, N)) for x in range(M)]

    # الخطوة 3: قياس سجل العمل وانهيار الدالة الموجية إلى قيمة عشوائية y
    measured_y = random.choice([y for _, y in entangled_states])
    matching_x = [x for x, y in entangled_states if y == measured_y]

    # بناء متجه الحالة المنهار (Collapsed Statevector) لسجل العد
    amp = 1.0 / math.sqrt(len(matching_x))
    counting_state = [amp if x in matching_x else 0j for x in range(M)]
    print(f"[*] انهيار سجل العمل عند القيمة y={measured_y} -> تراكب دوري عند x={matching_x}")

    # الخطوة 4: تطبيق تحويل فورييه الكمومي العكسي (IQFT)
    print("[*] تطبيق بوابات الطور ومصفوفة IQFT لحدوث التداخل البناء والهدام...")
    freq_state = apply_iqft(counting_state)

    # حساب توزيع الاحتمالات |alpha_k|^2 وفق قاعدة بورن (Born Rule)
    probabilities = [abs(alpha) ** 2 for alpha in freq_state]

    # الخطوة 5: أخذ عينة قياس احتمالية من سجل العد
    measured_k = random.choices(range(M), weights=probabilities, k=1)[0]
    phase = measured_k / M
    print(f"[*] نتيجة القياس الكمومي: k = {measured_k} (الطور المقاس = {measured_k}/{M} = {phase:.4f})")

    if measured_k == 0:
        return None, None

    # الخطوة 6: استخراج الدورة r باستخدام الكسور المستمرة (Continued Fractions)
    frac = Fraction(measured_k, M).limit_denominator(N)
    r = frac.denominator
    print(f"[*] تحليل الكسور المستمرة للطور -> الدورة المستنتجة r = {r}")

    if r % 2 != 0:
        return None, None

    # الخطوة 7: استخراج العوامل الأولية كلاسيكياً
    x_val = pow(a, r // 2, N)
    p = math.gcd(x_val - 1, N)
    q = math.gcd(x_val + 1, N)

    if p * q == N and p > 1 and q > 1:
        return p, q
    return None, None

if __name__ == "__main__":
    print("=== محاكي الدوائر الكمومية الحقيقي (Statevector + IQFT) ===")
    for attempt in range(1, 6):
        print(f"\n--- التجربة الكمومية #{attempt} (N=15, a=7) ---")
        p, q = quantum_circuit_shor_n15(a=7, num_counting_qubits=4)
        if p and q:
            print(f"[🔥] نجاح الكسر الكمومي الفيزيائي: 15 = {p} × {q}")
            break
