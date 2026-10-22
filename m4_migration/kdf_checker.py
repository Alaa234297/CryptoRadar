"""
M4 - وحدة التحقق من الهجرة
كاشف غياب KDF: يتحقق هل التطبيق يستخدم السر المشترك الخام مباشرة بدل اشتقاقه عبر KDF
"""

import inspect
import json
import time
import hashlib


class KDFChecker:
    """
    يفحص دوال معالجة السر المشترك (shared secret) بعد تبادل المفاتيح
    ويحدد هل تم تمريره عبر دالة اشتقاق مفاتيح (KDF) أم استُخدم خامًا مباشرة
    """

    KDF_INDICATORS = [
        "hkdf", "kdf", "derive_key", "derive", "pbkdf2", "scrypt", "argon2",
    ]

    DIRECT_USE_INDICATORS = [
        "shared_secret", "raw_secret", "shared_key",
    ]

    def __init__(self, source_code: str):
        self.source = source_code

    def check_kdf_usage(self) -> dict:
        """
        يحلل الكود المصدري نصيًا بحثًا عن استخدام KDF بعد الحصول على السر المشترك
        """
        source_lower = self.source.lower()

        has_kdf_call = any(indicator in source_lower for indicator in self.KDF_INDICATORS)

        # نبحث عن أنماط استخدام مباشر: السر المشترك يُستخدم كمفتاح دون أي دالة اشتقاق بينهما
        direct_usage_patterns = []
        lines = self.source.split("\n")
        for i, line in enumerate(lines):
            line_lower = line.lower()
            if any(ind in line_lower for ind in self.DIRECT_USE_INDICATORS):
                # نتحقق إذا كان السطر يستخدم السر مباشرة (مثلاً كمفتاح AES أو كمدخل تشفير مباشر)
                if "key=" in line_lower or "as_key" in line_lower or not has_kdf_call:
                    direct_usage_patterns.append({
                        "line_number": i + 1,
                        "line_content": line.strip(),
                    })

        return {
            "kdf_function_found": has_kdf_call,
            "direct_secret_usage_patterns": direct_usage_patterns,
            "direct_usage_count": len(direct_usage_patterns),
        }


def check_object_for_kdf(source_file_path: str, migration_id: str = "MIG-002") -> dict:
    """
    يقرأ ملف كود Python ويفحصه بحثًا عن غياب استخدام KDF بعد تبادل المفاتيح
    """
    start_time = time.time()

    with open(source_file_path, "r", encoding="utf-8") as f:
        source_code = f.read()

    checker = KDFChecker(source_code)
    analysis = checker.check_kdf_usage()

    elapsed = time.time() - start_time

    # الحكم: لو فيه استخدام مباشر للسر وما فيه أي دالة KDF، هذا ضعف
    is_vulnerable = analysis["direct_usage_count"] > 0 and not analysis["kdf_function_found"]

    result = {
        "migration_id": migration_id,
        "source_file": source_file_path,
        "scan_time_seconds": round(elapsed, 6),
        "kdf_function_found": analysis["kdf_function_found"],
        "direct_usage_count": analysis["direct_usage_count"],
        "direct_usage_lines": analysis["direct_secret_usage_patterns"],
        "security_pass": not is_vulnerable,
        "defect_type": "Missing KDF" if is_vulnerable else None,
        "severity": "عالية" if is_vulnerable else "لا يوجد",
        "remediation": (
            "مرّر السر المشترك عبر دالة اشتقاق مفاتيح معتمدة مثل HKDF-SHA256 قبل استخدامه كمفتاح تشفير"
            if is_vulnerable else "لا إجراء مطلوب"
        ),
    }

    return result


def demonstrate_correct_vs_incorrect():
    """يوضح الفرق بين استخدام صحيح (مع KDF) واستخدام خاطئ (بدون KDF) لنفس السر المشترك"""
    print("=" * 60)
    print("مقارنة: استخدام السر المشترك بدون KDF مقابل مع KDF")
    print("=" * 60)

    raw_shared_secret = b"\x12\x34\x56\x78" * 8  # محاكاة سر مشترك خام من ML-KEM (32 بايت)

    # الطريقة الخاطئة: استخدام السر الخام مباشرة كمفتاح
    incorrect_key = raw_shared_secret
    print(f"طريقة خاطئة (بدون KDF): المفتاح = السر الخام مباشرة ({len(incorrect_key)} بايت)")

    # الطريقة الصحيحة: تمرير السر عبر HKDF (هنا نحاكيها بـ SHA256 كتبسيط)
    correct_key = hashlib.sha256(raw_shared_secret + b"context_info_session_key").digest()
    print(f"طريقة صحيحة (مع KDF): المفتاح = HKDF(السر الخام + سياق) ({len(correct_key)} بايت)")

    print(f"هل المفتاحين مختلفين؟ {incorrect_key != correct_key}")
    print("الاستنتاج: استخدام KDF ينتج مفتاح مختلف تمامًا وآمن حتى لو تكرر السر الخام بسياقات متعددة")
    print("=" * 60)


def print_report(result: dict):
    print("=" * 60)
    print(f"تقرير كاشف KDF - {result['migration_id']}")
    print("=" * 60)
    print(f"الملف المفحوص: {result['source_file']}")
    print(f"هل وُجدت دالة KDF؟ {result['kdf_function_found']}")
    print(f"عدد أنماط الاستخدام المباشر المكتشفة: {result['direct_usage_count']}")
    for line in result["direct_usage_lines"]:
        print(f"  - السطر {line['line_number']}: {line['line_content']}")
    print(f"الحالة الأمنية: {'آمن ✅' if result['security_pass'] else 'معرّض للخطر ⚠️'}")
    if not result["security_pass"]:
        print(f"نوع العيب: {result['defect_type']}")
        print(f"الخطورة: {result['severity']}")
        print(f"الإصلاح المقترح: {result['remediation']}")
    print("=" * 60)


if __name__ == "__main__":
    demonstrate_correct_vs_incorrect()
    print()

    result = check_object_for_kdf("m4_migration/migration_app.py", migration_id="MIG-002-KeyExchange")
    print_report(result)

    with open("data/kdf_detection_report.json", "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print(f"\nتم حفظ التقرير في: data/kdf_detection_report.json")
