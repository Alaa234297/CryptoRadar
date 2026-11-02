"""
M5 - مصدّر SARIF (Static Analysis Results Interchange Format)
يحوّل نتائج الرادار (عيوب الهجرة وضعف الأصول) لصيغة SARIF 2.1.0 القياسية
المستخدمة بـ GitHub Code Scanning وأدوات SAST احترافية
"""

import json
import os
import sys
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils import get_logger

logger = get_logger("M5.sarif_exporter")

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")


def load_json(filename):
    path = os.path.join(DATA_DIR, filename)
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


SEVERITY_TO_SARIF_LEVEL = {
    "حرجة": "error",
    "حرجة جدًا": "error",
    "عالية": "error",
    "متوسطة إلى عالية": "warning",
    "متوسطة": "warning",
    "متوسطة إلى منخفضة": "note",
    "منخفضة": "note",
}


def severity_to_level(severity: str) -> str:
    for key, level in SEVERITY_TO_SARIF_LEVEL.items():
        if key in severity:
            return level
    return "note"


def build_sarif_rules(migration_radar: list) -> list:
    """يبني قائمة 'القواعد' الفريدة (rule definitions) من أنواع العيوب المكتشفة"""
    seen_defects = {}
    for entry in migration_radar:
        defect_type = entry.get("defect_type")
        if defect_type and defect_type not in seen_defects:
            rule_id = defect_type.replace(" ", "-").replace("(", "").replace(")", "").replace("/", "-")
            seen_defects[defect_type] = {
                "id": rule_id,
                "name": defect_type,
                "shortDescription": {"text": defect_type},
                "fullDescription": {"text": entry.get("recommended_action", defect_type)},
                "defaultConfiguration": {"level": severity_to_level(entry.get("severity", ""))},
                "properties": {"security-severity": severity_to_score(entry.get("severity", ""))},
            }
    return list(seen_defects.values())


def severity_to_score(severity: str) -> str:
    """يحوّل الخطورة العربية لنقاط CVSS تقريبية (مطلوبة بمعيار GitHub Security)"""
    if "حرجة" in severity:
        return "9.0"
    if "عالية" in severity:
        return "7.0"
    if "متوسطة" in severity:
        return "5.0"
    return "3.0"


def build_sarif_results(asset_radar: list, migration_radar: list) -> list:
    """يبني قائمة النتائج الفعلية (findings) بصيغة SARIF"""
    results = []

    for entry in migration_radar:
        defect_type = entry.get("defect_type")
        if not defect_type:
            continue
        rule_id = defect_type.replace(" ", "-").replace("(", "").replace(")", "").replace("/", "-")
        results.append({
            "ruleId": rule_id,
            "level": severity_to_level(entry.get("severity", "")),
            "message": {"text": f"{defect_type}: {entry.get('recommended_action', '')}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": entry.get("source_report", "unknown")},
                }
            }],
            "properties": {
                "migration_id": entry.get("migration_id", "N/A"),
                "security_pass": entry.get("security_pass", False),
            },
        })

    for asset in asset_radar:
        if "RSA" not in asset.get("algorithm", "") and asset.get("algorithm") != "N/A":
            continue
        severity = asset.get("severity", "")
        if "منخفضة" in severity:
            continue  # لا داعي لإبلاغ عن الأصول منخفضة الخطورة بـ SARIF
        results.append({
            "ruleId": "RSA-Asset-Risk",
            "level": severity_to_level(severity),
            "message": {"text": f"{asset.get('asset_type')}: {asset.get('reason', asset.get('recommended_action', ''))}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": asset.get("source", "unknown")},
                }
            }],
            "properties": {"asset_id": asset.get("asset_id", "N/A")},
        })

    return results


def export_to_sarif(output_path: str = None) -> dict:
    """يبني ملف SARIF كامل من نتائج الرادار الحالية"""
    if output_path is None:
        output_path = os.path.join(DATA_DIR, "cryptoradar_results.sarif")

    radar_data = load_json("radar_output.json") or {"asset_radar": [], "migration_radar": []}
    asset_radar = radar_data.get("asset_radar", [])
    migration_radar = radar_data.get("migration_radar", [])

    rules = build_sarif_rules(migration_radar)
    results = build_sarif_results(asset_radar, migration_radar)

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CryptoRadar",
                        "version": "1.0.0",
                        "informationUri": "https://github.com/your-repo/CryptoRadar",
                        "rules": rules,
                    }
                },
                "results": results,
                "invocations": [{
                    "executionSuccessful": True,
                    "endTimeUtc": datetime.now(timezone.utc).isoformat(),
                }],
            }
        ],
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(sarif_doc, f, indent=2, ensure_ascii=False)

    logger.info(f"تم تصدير SARIF بنجاح: {output_path} ({len(results)} نتيجة)")
    return {"output_path": output_path, "results_count": len(results), "rules_count": len(rules)}


if __name__ == "__main__":
    print("=" * 60)
    print("تصدير نتائج CryptoRadar بصيغة SARIF 2.1.0")
    print("=" * 60)

    summary = export_to_sarif()

    print(f"عدد القواعد (أنواع العيوب الفريدة): {summary['rules_count']}")
    print(f"عدد النتائج (findings): {summary['results_count']}")
    print(f"الملف المحفوظ: {summary['output_path']}")
    print("=" * 60)
    print("هذا الملف متوافق مع GitHub Code Scanning وأدوات SAST القياسية")
