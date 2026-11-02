"""
M2 - هجمة إعادة التشغيل (Replay Attack) - نسخة محسّنة
تثبت إمكانية إعادة استخدام توقيع JWT صالح، عبر فحصين مستقلين:
jti (معرف فريد) و exp (انتهاء الصلاحية الزمنية)، مع قياس الضرر المالي الفعلي
"""

import sys
import os
import time
import json
import base64

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils import get_logger

from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.exceptions import InvalidSignature

logger = get_logger("M2.replay_attack")


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64url_decode(data: str) -> bytes:
    padding = "=" * (4 - len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


class TokenServer:
    """
    خادم يصدر ويتحقق من توكنات RS256، بثلاثة أوضاع حماية مستقلة:
    بلا حماية / فحص jti فقط / فحص jti + exp معًا (الوضع الموصى به)
    """

    def __init__(self, check_jti: bool = False, check_exp: bool = False):
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = self.private_key.public_key()
        self.check_jti = check_jti
        self.check_exp = check_exp
        self.used_jti_set = set()

    def issue_token(self, payload: dict) -> str:
        header = {"alg": "RS256", "typ": "JWT"}
        header_b64 = b64url_encode(json.dumps(header).encode())
        payload_b64 = b64url_encode(json.dumps(payload).encode())
        signing_input = f"{header_b64}.{payload_b64}".encode()

        signature = self.private_key.sign(signing_input, asym_padding.PKCS1v15(), hashes.SHA256())
        sig_b64 = b64url_encode(signature)
        return f"{header_b64}.{payload_b64}.{sig_b64}"

    def process_transaction(self, token: str, current_time: float) -> dict:
        try:
            header_b64, payload_b64, sig_b64 = token.split(".")
            payload = json.loads(b64url_decode(payload_b64))
            signing_input = f"{header_b64}.{payload_b64}".encode()
            signature = b64url_decode(sig_b64)

            self.public_key.verify(signature, signing_input, asym_padding.PKCS1v15(), hashes.SHA256())

            if self.check_exp:
                exp = payload.get("exp")
                if exp is None or current_time > exp:
                    return {"success": False, "reason": "التوكن منتهي الصلاحية (exp)"}

            if self.check_jti:
                jti = payload.get("jti")
                if jti is None:
                    return {"success": False, "reason": "لا يوجد jti - مرفوض"}
                if jti in self.used_jti_set:
                    return {"success": False, "reason": "jti مستخدم من قبل (إعادة تشغيل مرفوضة)"}
                self.used_jti_set.add(jti)

            return {"success": True, "payload": payload}

        except InvalidSignature:
            return {"success": False, "reason": "توقيع غير صالح"}
        except Exception as e:
            return {"success": False, "reason": str(e)}


def run_replay_scenario(check_jti: bool, check_exp: bool, amount_per_transaction: float = 1000.0) -> dict:
    """يحاكي 3 محاولات إعادة تشغيل، ضمن فترة صلاحية التوكن (مهاجم سريع وواقعي)"""
    server = TokenServer(check_jti=check_jti, check_exp=check_exp)

    issue_time = time.time()
    expiry_time = issue_time + 300  # صلاحية 5 دقائق (واقعي لتوكن معاملات مالية)

    transaction_payload = {
        "action": "transfer_funds", "amount": amount_per_transaction,
        "to": "attacker_account", "jti": "tx-001", "exp": expiry_time,
    }
    legit_token = server.issue_token(transaction_payload)

    results = []
    for attempt in range(1, 4):
        # نحاكي المهاجم يعيد الإرسال بسرعة (بعد ثوانٍ قليلة، لا يزال ضمن الصلاحية)
        current_time = issue_time + (attempt * 2)
        result = server.process_transaction(legit_token, current_time)
        results.append({"attempt": attempt, **result})

    successful = [r for r in results if r.get("success")]
    total_financial_damage = len(successful) * amount_per_transaction
    legitimate_damage = amount_per_transaction  # المعاملة الأولى شرعية دائمًا
    unauthorized_damage = total_financial_damage - legitimate_damage

    return {
        "check_jti": check_jti,
        "check_exp": check_exp,
        "total_attempts": len(results),
        "successful_executions": len(successful),
        "total_financial_impact": total_financial_damage,
        "unauthorized_financial_impact": unauthorized_damage,
        "vulnerable_to_replay": len(successful) > 1,
        "results": results,
    }


def print_report(report: dict, label: str):
    print(f"\n--- {label} ---")
    for r in report["results"]:
        status = "✅ قُبل" if r.get("success") else f"❌ رُفض ({r.get('reason', 'N/A')})"
        print(f"  محاولة {r['attempt']}: {status}")
    print(f"إجمالي التنفيذات الناجحة: {report['successful_executions']} من {report['total_attempts']}")
    print(f"الأثر المالي الكلي: ${report['total_financial_impact']:.2f}")
    print(f"منه غير مصرّح به (ضرر الهجمة): ${report['unauthorized_financial_impact']:.2f}")
    print(f"عرضة لهجمة Replay؟ {'⚠️ نعم' if report['vulnerable_to_replay'] else '✅ لا'}")


def check_replay_protection(has_jti: bool, has_exp: bool, migration_id: str = "MIG-REPLAY-001") -> dict:
    """
    دالة بصيغة موحّدة مع باقي كاشفات M4 - تقيّم هل نظام توكنات معيّن محمي من الإعادة
    بناءً على وجود الحقلين الأساسيين (jti و exp) بتصميمه
    """
    is_protected = has_jti and has_exp

    if not has_jti and not has_exp:
        defect = "Replay Protection Missing (both jti and exp absent)"
        severity = "حرجة"
    elif not has_jti and has_exp:
        defect = "Replay Protection Incomplete (jti missing - primary replay defense absent)"
        severity = "عالية"
    elif has_jti and not has_exp:
        defect = "Replay Protection Incomplete (exp missing - no time-bound fallback)"
        severity = "متوسطة"
    else:
        defect = None
        severity = "لا يوجد"

    return {
        "migration_id": migration_id,
        "test_type": "Replay Protection Checker",
        "has_jti": has_jti,
        "has_exp": has_exp,
        "security_pass": is_protected,
        "defect_type": defect,
        "severity": severity,
        "remediation": (
            "أضف حقل jti فريد لكل توكن، وسجّل المستخدم منها بعد أول استخدام، "
            "بالإضافة لحقل exp قصير الأمد يتناسب مع حساسية العملية"
            if not is_protected else "لا إجراء مطلوب"
        ),
    }


if __name__ == "__main__":
    print("=" * 70)
    print("هجمة إعادة التشغيل (Replay Attack) - نسخة محسّنة")
    print("سيناريو: تحويل أموال 1000$، 3 محاولات إعادة إرسال خلال فترة الصلاحية")
    print("=" * 70)

    scenario_none = run_replay_scenario(check_jti=False, check_exp=False)
    print_report(scenario_none, "بدون أي حماية")

    scenario_jti_only = run_replay_scenario(check_jti=True, check_exp=False)
    print_report(scenario_jti_only, "فحص jti فقط")

    scenario_full = run_replay_scenario(check_jti=True, check_exp=True)
    print_report(scenario_full, "فحص jti + exp معًا (موصى به)")

    print("\n" + "=" * 70)
    print("فحص موحّد (بصيغة كاشفات M4)")
    print("=" * 70)
    for has_jti, has_exp in [(False, False), (True, False), (False, True), (True, True)]:
        check = check_replay_protection(has_jti, has_exp, migration_id=f"MIG-REPLAY-jti{has_jti}-exp{has_exp}")
        print(f"jti={has_jti}, exp={has_exp} → {check['severity']} | {check.get('defect_type', 'آمن')}")

    print("\n" + "=" * 70)
    print("💡 الخلاصة: الحماية الكاملة تتطلب الحقلين معًا، وليس أحدهما فقط")
    print("=" * 70)
