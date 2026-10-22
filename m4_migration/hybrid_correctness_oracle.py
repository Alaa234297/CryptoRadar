"""
M4 - وحدة التحقق من الهجرة
Hybrid Correctness Oracle: أداة عامة تتحقق تلقائيًا هل تطبيق هجين يستخدم فعليًا
كل الأسرار المدخلة (كلاسيكي + كمي) أم يتجاهل أحدها
"""

import json
import time
import os


def oracle_test(combine_function, secret_size: int = 32, migration_id: str = "MIG-003") -> dict:
    """
    يختبر أي دالة combine_secrets(classical_secret, pqc_secret) بشكل عام
    عبر تغيير كل سر على حدة ومراقبة هل النتيجة تتغير

    combine_function: دالة تاخذ (classical_secret: bytes, pqc_secret: bytes) وترجع bytes
    """
    start_time = time.time()

    base_classical = os.urandom(secret_size)
    base_pqc = os.urandom(secret_size)

    baseline_output = combine_function(base_classical, base_pqc)

    # اختبار 1: نغيّر السر الكلاسيكي فقط
    altered_classical = os.urandom(secret_size)
    output_altered_classical = combine_function(altered_classical, base_pqc)
    classical_contributes = output_altered_classical != baseline_output

    # اختبار 2: نغيّر السر الكمي فقط
    altered_pqc = os.urandom(secret_size)
    output_altered_pqc = combine_function(base_classical, altered_pqc)
    pqc_contributes = output_altered_pqc != baseline_output

    elapsed = time.time() - start_time

    is_properly_hybrid = classical_contributes and pqc_contributes

    if not pqc_contributes:
        defect = "PQC secret ignored - no post-quantum protection despite appearing hybrid"
        severity = "حرجة"
    elif not classical_contributes:
        defect = "Classical secret ignored - unusual but may indicate implementation error"
        severity = "متوسطة"
    else:
        defect = None
        severity = "لا يوجد"

    result = {
        "migration_id": migration_id,
        "test_type": "Hybrid Correctness Oracle",
        "scan_time_seconds": round(elapsed, 6),
        "classical_secret_contributes": classical_contributes,
        "pqc_secret_contributes": pqc_contributes,
        "is_properly_hybrid": is_properly_hybrid,
        "security_pass": is_properly_hybrid,
        "defect_type": defect,
        "severity": severity,
        "remediation": (
            "تأكد من أن دالة الدمج تستخدم كلا السرّين (الكلاسيكي والكمي) عبر KDF موحّد"
            if not is_properly_hybrid else "لا إجراء مطلوب"
        ),
    }

    return result


def print_report(result: dict):
    print("=" * 60)
    print(f"تقرير Hybrid Correctness Oracle - {result['migration_id']}")
    print("=" * 60)
    print(f"هل السر الكلاسيكي يؤثر على النتيجة؟ {result['classical_secret_contributes']}")
    print(f"هل السر الكمي (PQC) يؤثر على النتيجة؟ {result['pqc_secret_contributes']}")
    print(f"هل الدمج الهجين صحيح بالكامل؟ {result['is_properly_hybrid']}")
    print(f"الحالة الأمنية: {'آمن ✅' if result['security_pass'] else 'معرّض للخطر ⚠️'}")
    if not result["security_pass"]:
        print(f"نوع العيب: {result['defect_type']}")
        print(f"الخطورة: {result['severity']}")
        print(f"الإصلاح المقترح: {result['remediation']}")
    print("=" * 60)


if __name__ == "__main__":
    import sys
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from hybrid_app import CorrectHybridExchange, BrokenHybridExchange

    print("فحص التطبيق الصحيح:")
    correct = CorrectHybridExchange()
    result_correct = oracle_test(correct.combine_secrets, migration_id="MIG-003-Correct")
    print_report(result_correct)

    print("\nفحص التطبيق المعيب:")
    broken = BrokenHybridExchange()
    result_broken = oracle_test(broken.combine_secrets, migration_id="MIG-003-Broken")
    print_report(result_broken)

    all_results = {"correct_implementation": result_correct, "broken_implementation": result_broken}
    with open("data/hybrid_oracle_report.json", "w", encoding="utf-8") as f:
        json.dump(all_results, f, ensure_ascii=False, indent=2)
    print(f"\nتم حفظ التقرير في: data/hybrid_oracle_report.json")
