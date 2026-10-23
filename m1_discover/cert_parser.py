"""
M1 - وحدة الاكتشاف
Parser لشهادات X.509: يستخرج تفاصيل المفتاح العام وبيانات الشهادة
نسخة محسّنة: logging + error handling احترافي
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils import get_logger, ParsingError

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.exceptions import InvalidKey

logger = get_logger("M1.cert_parser")


def parse_certificate(file_path: str) -> dict:
    """
    يقرأ ملف شهادة X.509 (PEM) ويرجع تفاصيله كـ dictionary
    يرفع ParsingError برسالة واضحة عند أي فشل، بدل الانهيار الصامت
    """
    logger.debug(f"بدء تحليل الشهادة: {file_path}")

    if not os.path.exists(file_path):
        logger.error(f"الملف غير موجود: {file_path}")
        raise ParsingError(f"الملف غير موجود: {file_path}")

    try:
        with open(file_path, "rb") as f:
            cert_data = f.read()
    except (IOError, OSError) as e:
        logger.error(f"فشل قراءة الملف {file_path}: {e}")
        raise ParsingError(f"تعذّر قراءة الملف {file_path}: {e}") from e

    try:
        cert = x509.load_pem_x509_certificate(cert_data)
    except ValueError as e:
        logger.error(f"الملف ليس شهادة X.509 صالحة بصيغة PEM: {file_path}")
        raise ParsingError(f"الملف {file_path} ليس شهادة X.509 صالحة بصيغة PEM: {e}") from e

    public_key = cert.public_key()

    result = {
        "source": file_path,
        "type": "X.509 Certificate",
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "not_valid_before": str(cert.not_valid_before_utc),
        "not_valid_after": str(cert.not_valid_after_utc),
        "signature_algorithm": cert.signature_algorithm_oid._name,
        "is_rsa": isinstance(public_key, rsa.RSAPublicKey),
    }

    if isinstance(public_key, rsa.RSAPublicKey):
        numbers = public_key.public_numbers()
        result["algorithm"] = "RSA"
        result["key_size"] = public_key.key_size
        result["public_exponent_e"] = numbers.e
        result["modulus_n_digits"] = len(str(numbers.n))
        result["modulus_n_preview"] = str(numbers.n)[:50] + "..."

        try:
            key_usage = cert.extensions.get_extension_for_class(x509.KeyUsage).value
            if key_usage.digital_signature and not key_usage.key_encipherment:
                result["usage_type"] = "توقيع (Signature)"
            elif key_usage.key_encipherment:
                result["usage_type"] = "تبادل مفاتيح (Key Exchange)"
            else:
                result["usage_type"] = "غير محدد"
        except x509.ExtensionNotFound:
            result["usage_type"] = "غير محدد (لا يوجد Key Usage extension)"
            logger.debug(f"لا يوجد Key Usage extension بالشهادة: {file_path}")

        logger.info(f"تم تحليل شهادة RSA بنجاح: {file_path} (حجم المفتاح: {public_key.key_size} بت)")
    else:
        result["algorithm"] = type(public_key).__name__
        result["key_size"] = "N/A"
        logger.info(f"تم تحليل شهادة غير RSA ({type(public_key).__name__}): {file_path}")

    return result


def print_report(cert_info: dict):
    print("=" * 50)
    print("تقرير فحص الشهادة")
    print("=" * 50)
    for key, value in cert_info.items():
        print(f"{key}: {value}")
    print("=" * 50)


if __name__ == "__main__":
    try:
        cert_info = parse_certificate("data/samples/sample_cert.pem")
        print_report(cert_info)
    except ParsingError as e:
        logger.error(f"فشل التحليل: {e}")
        print(f"خطأ: {e}")
