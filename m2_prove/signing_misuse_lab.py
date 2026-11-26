import hashlib
import hmac
import json
import time
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

class IsolatedHSMVault:
    """
    محاكاة خزنة مفاتيح معزولة (HSM):
    المفتاح الخاص لا يخرج من الذاكرة أبداً، ولكن الخزنة توقع أي طلب يمر عبر طبقة التفويض.
    """
    def __init__(self, strict_domain_binding=False):
        self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = self._private_key.public_key()
        self.strict_domain_binding = strict_domain_binding

    def sign_raw_digest(self, digest_bytes: bytes) -> bytes:
        # ثغرة خطيرة: توقيع بصمة خام بدون التحقق من بنية المعاملة أو مصدرها
        return self._private_key.sign(
            digest_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )

    def sign_structured_tx(self, tx_payload: dict, auth_context: dict) -> bytes:
        if self.strict_domain_binding:
            # دفاع CryptoRadar: إلزام فصل النطاقات والتحقق من سلامة السياسة داخل الخزنة
            if auth_context.get("domain") != "PROD_TREASURY_V2":
                raise PermissionError("رفض التوقيع: اختلال في ربط النطاق (Domain Separation Violation)")
            if tx_payload.get("destination") not in auth_context.get("immutable_whitelist", []):
                raise PermissionError("رفض التوقيع: الوجهة غير مدرجة في القائمة البيضاء المحصنة داخل HSM")
        return self.sign_raw_digest(json.dumps(tx_payload, sort_keys=True).encode())

class DevOpsSigningPipeline:
    """
    الطبقة الوسيطة (CI/CD & DevOps Orchestrator) التي تتصل بخزنة HSM
    """
    def __init__(self, hsm: IsolatedHSMVault):
        self.hsm = hsm
        # ملف إعدادات السياسة على جهاز DevOps (عرضة للتعديل عند اختراق الجهاز)
        self.devops_policy_config = {
            "whitelist": ["0xColdStorage_Official_Vault"],
            "require_mfa": True
        }

    def process_withdrawal(self, destination: str, amount_usd: int):
        if destination not in self.devops_policy_config["whitelist"]:
            raise PermissionError(f"[DevOps Gate] تم حظر التحويل إلى عنوان غير مصرح به: {destination}")

        tx = {
            "destination": destination,
            "amount_usd": amount_usd,
            "timestamp": int(time.time())
        }
        auth_context = {
            "domain": "LEGACY_SIGNER",
            "immutable_whitelist": ["0xColdStorage_Official_Vault"]
        }
        signature = self.hsm.sign_structured_tx(tx, auth_context)
        return tx, signature

def run_lab():
    print("=================================================================")
    print("🔬 مختبر محاكاة إساءة استخدام بنية التوقيع (Signing Misuse Lab)")
    print("=================================================================\n")

    # 1. إعداد البيئة الضعيفة (الاعتماد على فحص DevOps فقط بدون حماية داخل HSM)
    vulnerable_hsm = IsolatedHSMVault(strict_domain_binding=False)
    pipeline = DevOpsSigningPipeline(vulnerable_hsm)

    print("[1] الحالة الطبيعية: تحويل شرعي إلى الخزنة الرسمية...")
    tx, sig = pipeline.process_withdrawal("0xColdStorage_Official_Vault", 50_000_000)
    print(f"    ✅ تم التوقيع بنجاح | طول التوقيع: {len(sig)} بايت\n")

    # 2. محاكاة الهجوم (اختراق جهاز مهندس DevOps وتعديل السياسة دون سرقة المفتاح الخاص)
    print("[2] محاكاة الهجوم: اختراق بيئة DevOps وتعديل القائمة البيضاء (Key Misuse)...")
    attacker_wallet = "0xAttacker_Drainer_Address_999"
    pipeline.devops_policy_config["whitelist"].append(attacker_wallet)

    tx_malicious, sig_malicious = pipeline.process_withdrawal(attacker_wallet, 6_300_000_000)
    print(f"    🚨 كارثة أمنية! الخزنة وقّعت معاملة سرقة بقيمة ${tx_malicious['amount_usd']:,}")
    print("    🚨 السبب: لم يتم كسر RSA أو سرقة المفتاح الخاص، بل تم خداع طبقة التفويض!\n")

    # 3. تفعيل دفاعات CryptoRadar (ربط النطاق وفحص السياسة داخل الخزنة المعزولة)
    print("[3] تفعيل دفاعات CryptoRadar (Cryptographic Intent & Domain Binding)...")
    hardened_hsm = IsolatedHSMVault(strict_domain_binding=True)
    hardened_pipeline = DevOpsSigningPipeline(hardened_hsm)
    hardened_pipeline.devops_policy_config["whitelist"].append(attacker_wallet)

    try:
        hardened_pipeline.process_withdrawal(attacker_wallet, 6_300_000_000)
    except PermissionError as blocked:
        print(f"    🛡️ نجح الدفاع! الخزنة أوقفت الهجوم رغم اختراق DevOps: {blocked}")

if __name__ == "__main__":
    run_lab()
