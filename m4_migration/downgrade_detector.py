"""
M4 - وحدة التحقق من الهجرة
كاشف Downgrade تلقائي: يفحص أي "خادم مُهاجَر" ويحدد هل لا يزال يقبل خوارزميات كلاسيكية (RSA)
"""

import inspect
import json
import time


class DowngradeDetector:
    """
    يفحص كائن خادم (server object) ويبحث عن علامات قبول مسارات كلاسيكية غير آمنة
    لا يحتاج معرفة مسبقة بشكل الخادم - يعمل عبر الفحص الديناميكي (introspection)
    """

    # كلمات مفتاحية تدل على وجود مسار كلاسيكي (غير PQC) بالكود
    LEGACY_INDICATORS = [
        "rsa", "legacy", "fallback", "classic", "deprecated", "old",
    ]

    PQC_INDICATORS = [
        "ml_kem", "ml-kem", "mlkem", "ml_dsa", "ml-dsa", "mldsa",
        "kyber", "dilithium", "pqc", "kem",
    ]

    def __init__(self, target_object):
        self.target = target_object
        self.findings = []

    def scan_attributes(self) -> list:
        """يفحص خصائص الكائن (attributes) بحثًا عن مفاتيح أو كائنات كلاسيكية محتفظ بها"""
        findings = []
        for attr_name in dir(self.target):
            if attr_name.startswith("__"):
                continue

            attr_lower = attr_name.lower()
            if any(indicator in attr_lower for indicator in self.LEGACY_INDICATORS):
                try:
                    value = getattr(self.target, attr_name)
                    if value is not None and not callable(value):
                        findings.append({
                            "finding_type": "legacy_attribute_retained",
                            "attribute": attr_name,
                            "description": f"الكائن يحتفظ بخاصية '{attr_name}' قد تشير لمسار كلاسيكي غير محذوف",
                        })
                except Exception:
                    pass

        return findings

    def scan_methods(self) -> list:
        """يفحص دوال الكائن (methods) بحثًا عن مسارات تقبل تشفير كلاسيكي"""
        findings = []
        for method_name in dir(self.target):
            if method_name.startswith("__"):
                continue

            method_lower = method_name.lower()
            if any(indicator in method_lower for indicator in self.LEGACY_INDICATORS):
                findings.append({
                    "finding_type": "legacy_method_exposed",
                    "method": method_name,
                    "description": f"الكائن يعرّض دالة '{method_name}' قد تسمح باستخدام مسار كلاسيكي",
                })

        return findings

    def check_dual_path_risk(self) -> dict:
        """
        يتحقق من وجود 'مسارين' بنفس الوقت: مسار PQC ومسار كلاسيكي
        وجود الاثنين معًا هو التعريف العملي لثغرة Downgrade
        """
        has_pqc_path = any(
            any(ind in attr.lower() for ind in self.PQC_INDICATORS)
            for attr in dir(self.target)
        )
        has_legacy_path = any(
            any(ind in attr.lower() for ind in self.LEGACY_INDICATORS)
            for attr in dir(self.target)
        )

        return {
            "has_pqc_path": has_pqc_path,
            "has_legacy_path": has_legacy_path,
            "dual_path_detected": has_pqc_path and has_legacy_path,
        }


def run_detection(target_object, migration_id: str = "MIG-001") -> dict:
    """
    ينفذ فحص Downgrade كامل على كائن معيّن ويرجع تقرير منظم
    """
    start_time = time.time()

    detector = DowngradeDetector(target_object)
    attribute_findings = detector.scan_attributes()
    method_findings = detector.scan_methods()
    dual_path = detector.check_dual_path_risk()

    elapsed = time.time() - start_time

    all_findings = attribute_findings + method_findings
    is_vulnerable = dual_path["dual_path_detected"] or len(all_findings) > 0

    result = {
        "migration_id": migration_id,
        "target_class": type(target_object).__name__,
        "scan_time_seconds": round(elapsed, 6),
        "dual_path_analysis": dual_path,
        "findings_count": len(all_findings),
        "findings": all_findings,
        "functional_pass": None,  # يُملأ خارجيًا من اختبار وظيفي منفصل
        "security_pass": not is_vulnerable,
        "defect_type": "Downgrade Risk" if is_vulnerable else None,
        "severity": "حرجة" if is_vulnerable else "لا يوجد",
        "remediation": (
            "احذف كل الخصائص والدوال المرتبطة بالتشفير الكلاسيكي بعد التأكد من اكتمال الهجرة"
            if is_vulnerable else "لا إجراء مطلوب"
        ),
    }

    return result


def print_report(result: dict):
    print("=" * 60)
    print(f"تقرير كاشف Downgrade - {result['migration_id']}")
    print("=" * 60)
    print(f"الكائن المفحوص: {result['target_class']}")
    print(f"زمن الفحص: {result['scan_time_seconds']} ثانية")
    print(f"يوجد مسار PQC: {result['dual_path_analysis']['has_pqc_path']}")
    print(f"يوجد مسار كلاسيكي: {result['dual_path_analysis']['has_legacy_path']}")
    print(f"عدد النتائج المكتشفة: {result['findings_count']}")
    for finding in result["findings"]:
        print(f"  - [{finding['finding_type']}] {finding['description']}")
    print(f"الحالة الأمنية: {'آمن ✅' if result['security_pass'] else 'معرّض للخطر ⚠️'}")
    if not result["security_pass"]:
        print(f"نوع العيب: {result['defect_type']}")
        print(f"الخطورة: {result['severity']}")
        print(f"الإصلاح المقترح: {result['remediation']}")
    print("=" * 60)


if __name__ == "__main__":
    import sys
    import os
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from migration_app import MigratedKeyExchangeServer

    server = MigratedKeyExchangeServer()
    result = run_detection(server, migration_id="MIG-001-KeyExchange")
    print_report(result)

    with open("data/downgrade_detection_report.json", "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print(f"\nتم حفظ التقرير في: data/downgrade_detection_report.json")
