"""
M2 - هجمة إعادة التشغيل (Replay Attack)
تثبت إمكانية إعادة استخدام توقيع JWT صالح وشرعي عدة مرات،
عندما يفتقد الخادم لفحص انتهاء الصلاحية (exp) أو معرف فريد لمنع التكرار (jti)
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
    """خادم يصدر ويتحقق من توكنات موقّعة RS256، بوضعين: مع/بدون حماية من الإعادة"""

    def __init__(self, protect_against_replay: bool = False):
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = self.private_key.public_key()
        self.protect_against_replay = protect_against_replay
        self.used_jti_set = set()  # سجل المعرفات المستخدمة (يُفعّل فقط عند الحماية)

    def issue_token(self, payload: dict) -> str:
        header = {"alg": "RS256", "typ": "JWT"}
        header_b64 = b64url_encode(json.dumps(header).encode())
        payload_b64 = b64url_encode(json.dumps(payload).encode())
        signing_input = f"{header_b64}.{payload_b64}".encode()

        signature = self.private_key.sign(signing_input, asym_padding.PKCS1v15(), hashes.SHA256())
        sig_b64 = b64url_encode(signature)
        return f"{header_b64}.{payload_b64}.{sig_b64}"

    def process_transaction(self, token: str) -> dict:
        """
        يعالج 'عملية حساسة' (مثل تحويل أموال) بناءً على توكن صالح
        في الوضع المحمي: يرفض أي jti استُخدم من قبل (حتى لو التوقيع صحيح رياضيًا)
        في الوضع غير المحمي: يقبل أي توقيع صالح، بغض النظر عن التكرار
        """
        try:
            header_b64, payload_b64, sig_b64 = token.split(".")
            payload = json.loads(b64url_decode(payload_b64))
            signing_input = f"{header_b64}.{payload_b64}".encode()
            signature = b64url_decode(sig_b64)

            self.public_key.verify(signature, signing_input, asym_padding.PKCS1v15(), hashes.SHA256())

            if self.protect_against_replay:
                jti = payload.get("jti")
                if jti is None:
                    return {"success": False, "reason": "لا يوجد jti - مرفوض بالوضع المحمي"}
                if jti in self.used_jti_set:
                    return {"success": False, "reason": "تم استخدام هذا التوكن من قبل (jti مكرر)"}
                self.used_jti_set.add(jti)

            return {"success": True, "payload": payload}

        except InvalidSignature:
            return {"success": False, "reason": "توقيع غير صالح"}
        except Exception as e:
            return {"success": False, "reason": str(e)}


def run_replay_attack(protected: bool) -> dict:
    """يحاكي مهاجمًا يعترض توكنًا شرعيًا ويعيد استخدامه عدة مرات"""
    server = TokenServer(protect_against_replay=protected)

    transaction_payload = {"action": "transfer_funds", "amount": 1000, "to": "attacker_account", "jti": "tx-001"}
    legit_token = server.issue_token(transaction_payload)

    logger.debug(f"بدء محاكاة إعادة التشغيل (محمي={protected})")

    results = []
    for attempt in range(1, 4):  # نحاول إعادة إرسال نفس التوكن 3 مرات
        result = server.process_transaction(legit_token)
        results.append({"attempt": attempt, **result})

    successful_replays = sum(1 for r in results if r.get("success"))

    return {
        "protected_mode": protected,
        "total_attempts": len(results),
        "successful_executions": successful_replays,
        "vulnerable_to_replay": successful_replays > 1,
        "results": results,
    }


def print_report(report: dict, label: str):
    print(f"\n--- {label} ---")
    print(f"إجمالي المحاولات: {report['total_attempts']}")
    print(f"عدد مرات القبول الناجح: {report['successful_executions']}")
    for r in report["results"]:
        status = "✅ قُبل" if r.get("success") else f"❌ رُفض ({r.get('reason', 'N/A')})"
        print(f"  محاولة {r['attempt']}: {status}")
    print(f"عرضة لهجمة Replay؟ {'⚠️ نعم' if report['vulnerable_to_replay'] else '✅ لا'}")


if __name__ == "__main__":
    print("=" * 70)
    print("هجمة إعادة التشغيل (Replay Attack)")
    print("=" * 70)

    print("\nسيناريو: مهاجم يعترض توكن 'تحويل أموال' شرعيًا، ويحاول إعادة إرساله 3 مرات")

    unprotected_result = run_replay_attack(protected=False)
    print_report(unprotected_result, "الخادم غير المحمي (بدون فحص jti)")

    protected_result = run_replay_attack(protected=True)
    print_report(protected_result, "الخادم المحمي (يفحص jti لمنع التكرار)")

    print("\n" + "=" * 70)
    print("💡 الخلاصة الأمنية:")
    print("   التوقيع الصحيح رياضيًا لا يعني أن العملية آمنة من التكرار.")
    print("   الحل: كل توكن حساس يجب أن يحمل معرّفًا فريدًا (jti) يُسجَّل بعد")
    print("   الاستخدام الأول، بالإضافة إلى وقت انتهاء صلاحية قصير (exp).")
    print("=" * 70)
