"""
M3 - وحدة تقييم الخطر الكمي
محرك معادلة Mosca: X + Y > Z لتحديد التعرض الكمي لكل أصل
"""

import json


# جداول التقدير حسب الوثيقة الأصلية
SECRECY_LIFETIME_X = {
    "جلسة قصيرة": 0.03,       # يوم تقريبًا كسنة
    "بيانات طبية": 10,
    "سجل مالي": 7,
    "شهادة جذر": 20,
}

MIGRATION_TIME_Y = {
    "مكتبة": 0.25,      # ~3 شهور
    "إعداد": 0.5,
    "كود مدمج": 0.5,     # ~6 شهور
    "نظام خارجي": 1,
}

# سيناريوهات Z (الزمن المتوقع لظهور حاسوب كمي خطير)
QUANTUM_SCENARIOS_Z = {
    "متفائل (10 سنوات)": 10,
    "معتدل (15 سنة)": 15,
    "متحفظ (20 سنة)": 20,
}


def assess_quantum_risk(usage_type: str, data_sensitivity: str = "سجل مالي",
                          migration_complexity: str = "كود مدمج") -> dict:
    """
    يحسب التعرض الكمي لأصل معيّن بناءً على نوع استخدامه
    """
    x = SECRECY_LIFETIME_X.get(data_sensitivity, 7)
    y = MIGRATION_TIME_Y.get(migration_complexity, 0.5)

    results = {}
    for scenario_name, z in QUANTUM_SCENARIOS_Z.items():
        exposed = (x + y) > z
        margin = z - (x + y)
        results[scenario_name] = {
            "exposed": exposed,
            "security_margin_years": round(margin, 2),
        }

    # تصنيف الخطورة العام بناءً على نوع الاستخدام (حسب جدول الوثيقة)
    if "تبادل مفاتيح" in usage_type or "Key Exchange" in usage_type:
        severity = "خطر عالٍ"
    elif "توقيع" in usage_type or "Signature" in usage_type:
        severity = "خطر عالٍ (توقيع طويل الأمد)" if x >= 7 else "خطر متوسط"
    elif "مصادقة" in usage_type or "Authentication" in usage_type:
        severity = "خطر متوسط إلى منخفض"
    else:
        severity = "غير محدد"

    return {
        "usage_type": usage_type,
        "X_secrecy_lifetime": x,
        "Y_migration_time": y,
        "scenarios": results,
        "overall_severity": severity,
    }


def assess_cbom(cbom_path: str, output_path: str):
    """يقرأ ملف CBOM من M1 ويحسب الخطر الكمي لكل أصل فيه"""
    with open(cbom_path, "r", encoding="utf-8") as f:
        cbom = json.load(f)

    assessments = []
    for asset in cbom:
        usage_type = asset.get("usage_type", "غير محدد")
        asset_id = asset.get("asset_id", "N/A")

        assessment = assess_quantum_risk(usage_type)
        assessment["asset_id"] = asset_id
        assessment["asset_type"] = asset.get("type", "N/A")

        assessments.append(assessment)

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(assessments, f, ensure_ascii=False, indent=2)

    print(f"تم حفظ تقييم الخطر الكمي في: {output_path}")
    return assessments


def print_report(assessments: list):
    print("=" * 70)
    print("تقرير تقييم الخطر الكمي (معادلة Mosca)")
    print("=" * 70)
    for a in assessments:
        print(f"\n[{a['asset_id']}] نوع: {a['asset_type']}")
        print(f"  استخدام: {a['usage_type']}")
        print(f"  X (عمر السرية) = {a['X_secrecy_lifetime']} سنة | Y (مدة الهجرة) = {a['Y_migration_time']} سنة")
        print(f"  الخطورة العامة: {a['overall_severity']}")
        for scenario, data in a["scenarios"].items():
            status = "⚠️ معرّض" if data["exposed"] else "✅ آمن"
            print(f"    - سيناريو {scenario}: {status} (هامش أمني: {data['security_margin_years']} سنة)")
    print("=" * 70)


if __name__ == "__main__":
    assessments = assess_cbom("data/cbom_output.json", "data/quantum_assessment.json")
    print_report(assessments)
