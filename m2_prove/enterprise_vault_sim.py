import hashlib
import hmac
import json
import time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


class EnterpriseSigningVault:
    def __init__(self, hardened: bool = False, policy_secret: bytes = b"VAULT_INTERNAL_POLICY_KEY_2026"):
        self._private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.public_key = self._private_key.public_key()
        self.hardened = hardened
        self._policy_secret = policy_secret
        self._allowed_destinations = {"0xOfficialTreasuryVault"}
        self._max_amount = 100_000_000

    def create_signed_policy_token(self, destinations: list[str], max_amount: int) -> str:
        payload = json.dumps({"destinations": sorted(destinations), "max_amount": max_amount}, sort_keys=True).encode()
        mac = hmac.new(self._policy_secret, payload, hashlib.sha256).hexdigest()
        return f"{payload.decode()}|{mac}"

    def _verify_policy_token(self, token: str) -> dict:
        if not token or "|" not in token:
            raise PermissionError("رفض التوقيع: رمز السياسة مفقود أو تالف.")
        raw_payload, mac = token.rsplit("|", 1)
        expected = hmac.new(self._policy_secret, raw_payload.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(mac, expected):
            raise PermissionError("رفض التوقيع: فشل التحقق من سلامة سياسة التفويض (Policy Tampering Detected).")
        return json.loads(raw_payload)

    def sign_transaction(self, tx: dict, context: dict, policy_token: str = "") -> bytes:
        digest = hashlib.sha256(json.dumps(tx, sort_keys=True).encode()).digest()

        if not self.hardened:
            # بيئة غير محصّنة: تعتمد على السياق المرسل من الخارج دون تحقق داخلي صارم
            return self._private_key.sign(
                digest,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256(),
            )

        # بيئة مؤسسية محصّنة: تحقق داخلي من النطاق، سلامة السياسة، الوجهة، والسقف
        if context.get("domain") != "ENTERPRISE_SETTLEMENT_V1":
            raise PermissionError("رفض التوقيع: نطاق الطلب غير مطابق لنطاق التسوية المؤسسية (Domain Mismatch).")

        if not context.get("mfa_verified") or not context.get("approver"):
            raise PermissionError("رفض التوقيع: غياب اعتماد التفويض أو التحقق الثنائي.")

        now = int(time.time())
        ts = int(tx.get("timestamp", 0))
        if abs(now - ts) > 60:
            raise PermissionError("رفض التوقيع: طابع زمني خارج النافذة المسموحة (Replay / Stale Window).")

        policy = self._verify_policy_token(policy_token)
        dest = tx.get("destination")
        amount = int(tx.get("amount", 0))

        if dest not in policy.get("destinations", []) or dest not in self._allowed_destinations:
            raise PermissionError(f"رفض التوقيع: الوجهة ({dest}) غير معتمدة في السياسة المحصّنة.")

        if amount <= 0 or amount > min(policy.get("max_amount", 0), self._max_amount):
            raise PermissionError(f"رفض التوقيع: المبلغ ({amount}) يتجاوز الحد المسموح به.")

        return self._private_key.sign(
            digest,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )


def run_enterprise_simulation():
    print("=================================================================")
    print("🏢 محاكاة مؤسسة افتراضية عالية الحماية: هجوم التفويض vs التحصين")
    print("=================================================================\n")

    # 1. مؤسسة ذات حماية ضعيفة في طبقة التوقيع
    weak_vault = EnterpriseSigningVault(hardened=False)
    weak_whitelist = ["0xOfficialTreasuryVault"]

    print("[1] تجربة عملية مشروعة في المؤسسة الضعيفة...")
    legit_tx = {"destination": "0xOfficialTreasuryVault", "amount": 25_000_000, "timestamp": int(time.time())}
    if legit_tx["destination"] in weak_whitelist:
        sig = weak_vault.sign_transaction(legit_tx, {"domain": "LEGACY"})
        print(f"    ✅ تم توقيع العملية المشروعة ({len(sig)} بايت).\n")

    print("[2] محاكاة اختراق طبقة التشغيل وتعديل الوجهة دون كسر المفتاح الخاص...")
    weak_whitelist.append("0xUnauthorizedExternalWallet")
    attack_tx = {"destination": "0xUnauthorizedExternalWallet", "amount": 6_300_000_000, "timestamp": int(time.time())}
    if attack_tx["destination"] in weak_whitelist:
        mal_sig = weak_vault.sign_transaction(attack_tx, {"domain": "LEGACY"})
        print(f"    🚨 تم التوقيع على عملية غير مشروعة ({len(mal_sig)} بايت) بسبب ضعف التحقق داخل الخزنة!\n")

    # 2. مؤسسة محصّنة (Hardened Enterprise)
    hardened_vault = EnterpriseSigningVault(hardened=True)
    valid_token = hardened_vault.create_signed_policy_token(["0xOfficialTreasuryVault"], 100_000_000)

    print("[3] تجربة عملية مشروعة في المؤسسة المحصّنة مع تفويض سليم...")
    ok_tx = {"destination": "0xOfficialTreasuryVault", "amount": 20_000_000, "timestamp": int(time.time())}
    ok_sig = hardened_vault.sign_transaction(
        ok_tx,
        {"domain": "ENTERPRISE_SETTLEMENT_V1", "mfa_verified": True, "approver": "risk_officer_01"},
        policy_token=valid_token,
    )
    print(f"    ✅ تم قبول وتوقيع العملية المشروعة بأمان ({len(ok_sig)} بايت).\n")

    print("[4] إعادة نفس هجوم تعديل الوجهة والمبلغ ضد المؤسسة المحصّنة...")
    try:
        hardened_vault.sign_transaction(
            attack_tx,
            {"domain": "ENTERPRISE_SETTLEMENT_V1", "mfa_verified": True, "approver": "risk_officer_01"},
            policy_token=valid_token,
        )
    except PermissionError as err:
        print(f"    🛡️ تم إحباط الهجوم داخل الخزنة: {err}\n")

    print("[5] محاولة تزوير رمز السياسة من مهاجم يحاول تجاوز القائمة البيضاء...")
    forged_token = '{"destinations": ["0xUnauthorizedExternalWallet"], "max_amount": 999999999999}|0000'
    try:
        hardened_vault.sign_transaction(
            attack_tx,
            {"domain": "ENTERPRISE_SETTLEMENT_V1", "mfa_verified": True, "approver": "risk_officer_01"},
            policy_token=forged_token,
        )
    except PermissionError as err:
        print(f"    🛡️ تم رفض السياسة المزورة فوراً: {err}")


if __name__ == "__main__":
    run_enterprise_simulation()
