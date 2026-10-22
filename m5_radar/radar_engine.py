"""
M5 - وحدة الرادار
يجمع نتائج M1 (الاكتشاف) + M3 (الخطر الكمي) + M4 (الهجرة) بخريطة أولويات موحّدة
يميّز بين خطورة الأصول الفردية وخطورة عمليات الهجرة المنفصلة
"""

import json
import os


def determine_asset_severity(asset: dict, quantum: dict) -> dict:
    """يحدد خطورة أصل فردي بناءً على نوعه، استخدامه، وتعرضه الكمي فقط (بدون عيوب هجرة)"""

    if asset.get("is_rsa") and isinstance(asset.get("key_size"), int) and asset.get("key_size") < 1024:
        return {
            "severity": "حرجة",
            "reason": "RSA ضعيف قابل للكسر مباشرة (حجم مفتاح صغير جدًا)",
            "action": "استبدال فوري",
            "priority_score": 95,
        }

    usage = asset.get("usage_type", "")
    is_exposed = False
    if quantum:
        scenarios = quantum.get("scenarios", {})
        is_exposed = any(s.get("exposed", False) for s in scenarios.values())

    if "تبادل مفاتيح" in usage or "Key Exchange" in usage:
        if is_exposed:
            return {"severity": "عالية", "reason": "RSA لتبادل مفاتيح، معرّض كميًا",
                     "action": "هجرة هجينة إلى ML-KEM", "priority_score": 80}

    if "توقيع" in usage or "Signature" in usage:
        if is_exposed:
            return {"severity": "عالية", "reason": "RSA لتوقيع، معرّض كميًا طويل الأمد",
                     "action": "هجرة إلى ML-DSA", "priority_score": 75}
        return {"severity": "متوسطة", "reason": "RSA لتوقيع قصير الأمد",
                 "action": "هجرة مخططة", "priority_score": 50}

    if "مصادقة" in usage or "Authentication" in usage:
        return {"severity": "متوسطة إلى منخفضة", "reason": "RSA لمصادقة، خطر كمي محدود حاليًا",
                 "action": "مراقبة وتخطيط هجرة تدريجي", "priority_score": 30}

    if not asset.get("is_rsa", False):
        return {"severity": "منخفضة", "reason": "لا يوجد RSA بهذا الأصل",
                 "action": "مراقبة دورية", "priority_score": 10}

    return {"severity": "منخفضة", "reason": "لم يتم تصنيف الخطر بدقة",
             "action": "مراجعة يدوية", "priority_score": 20}


def build_asset_radar(cbom_path: str, quantum_path: str) -> list:
    """يبني قائمة خطورة للأصول الفردية (M1 + M3 فقط)"""
    with open(cbom_path, "r", encoding="utf-8") as f:
        cbom = json.load(f)

    quantum_by_asset = {}
    if os.path.exists(quantum_path):
        with open(quantum_path, "r", encoding="utf-8") as f:
            quantum_data = json.load(f)
        quantum_by_asset = {q["asset_id"]: q for q in quantum_data}

    radar = []
    for asset in cbom:
        asset_id = asset.get("asset_id", "N/A")
        quantum = quantum_by_asset.get(asset_id)
        decision = determine_asset_severity(asset, quantum)

        radar.append({
            "asset_id": asset_id,
            "asset_type": asset.get("type", "N/A"),
            "source": asset.get("source", "N/A"),
            "algorithm": asset.get("algorithm", asset.get("algorithm_declared", "N/A")),
            "usage_type": asset.get("usage_type", "N/A"),
            "severity": decision["severity"],
            "reason": decision["reason"],
            "recommended_action": decision["action"],
            "priority_score": decision["priority_score"],
        })

    radar.sort(key=lambda x: x["priority_score"], reverse=True)
    return radar


def build_migration_radar(migration_reports: list) -> list:
    """يبني قائمة خطورة منفصلة لعمليات الهجرة المفحوصة بـ M4 (مستقلة عن أصول CBOM)"""
    migration_radar = []

    for report_path in migration_reports:
        if not os.path.exists(report_path):
            continue
        with open(report_path, "r", encoding="utf-8") as f:
            report = json.load(f)

        entries_to_check = []
        if isinstance(report, dict) and "defect_type" in report:
            entries_to_check.append(report)
        elif isinstance(report, dict):
            for key, value in report.items():
                if isinstance(value, dict):
                    entries_to_check.append(value)

        for entry in entries_to_check:
            if not entry.get("defect_type"):
                continue
            severity_map = {"حرجة": 100, "عالية": 80, "متوسطة": 50}
            score = severity_map.get(entry.get("severity", ""), 40)

            migration_radar.append({
                "migration_id": entry.get("migration_id", "N/A"),
                "source_report": report_path,
                "defect_type": entry.get("defect_type"),
                "severity": entry.get("severity", "غير محدد"),
                "functional_pass": entry.get("functional_pass", "N/A"),
                "security_pass": entry.get("security_pass", False),
                "recommended_action": entry.get("remediation", "مراجعة مطلوبة"),
                "priority_score": score,
            })

    migration_radar.sort(key=lambda x: x["priority_score"], reverse=True)
    return migration_radar


def print_full_report(asset_radar: list, migration_radar: list):
    print("=" * 80)
    print("🎯 رادار الأصول التشفيرية - CryptoRadar")
    print("=" * 80)
    for entry in asset_radar:
        print(f"\n[{entry['asset_id']}] {entry['asset_type']}")
        print(f"  المصدر: {entry['source']}")
        print(f"  الخوارزمية: {entry['algorithm']} | الاستخدام: {entry['usage_type']}")
        print(f"  الخطورة: {entry['severity']} (نقاط: {entry['priority_score']})")
        print(f"  السبب: {entry['reason']}")
        print(f"  الإجراء: {entry['recommended_action']}")

    print("\n" + "=" * 80)
    print("⚠️  رادار عيوب الهجرة - CryptoRadar")
    print("=" * 80)
    if not migration_radar:
        print("لا توجد عيوب هجرة مسجّلة")
    for entry in migration_radar:
        print(f"\n[{entry['migration_id']}] من: {entry['source_report']}")
        print(f"  نجاح وظيفي: {entry['functional_pass']} | نجاح أمني: {entry['security_pass']}")
        print(f"  نوع العيب: {entry['defect_type']}")
        print(f"  الخطورة: {entry['severity']} (نقاط: {entry['priority_score']})")
        print(f"  الإجراء: {entry['recommended_action']}")

    print("\n" + "=" * 80)
    print(f"إجمالي الأصول: {len(asset_radar)} | إجمالي عيوب الهجرة: {len(migration_radar)}")
    print("=" * 80)


if __name__ == "__main__":
    migration_reports = [
        "data/downgrade_detection_report.json",
        "data/kdf_detection_report.json",
        "data/hybrid_oracle_report.json",
    ]

    asset_radar = build_asset_radar("data/cbom_output.json", "data/quantum_assessment.json")
    migration_radar = build_migration_radar(migration_reports)

    print_full_report(asset_radar, migration_radar)

    with open("data/radar_output.json", "w", encoding="utf-8") as f:
        json.dump({"asset_radar": asset_radar, "migration_radar": migration_radar}, f, ensure_ascii=False, indent=2)
    print(f"\nتم حفظ الرادار الكامل في: data/radar_output.json")
