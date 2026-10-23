"""
M1 - وحدة الاكتشاف
Parser لمفاتيح SSH العامة - نسخة محسّنة بـ logging وerror handling
"""

import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils import get_logger, ParsingError

from cryptography.hazmat.primitives.serialization import load_ssh_public_key
from cryptography.hazmat.primitives.asymmetric import rsa

logger = get_logger("M1.ssh_parser")


def parse_ssh_key(file_path: str) -> dict:
    logger.debug(f"بدء تحليل مفتاح SSH: {file_path}")

    if not os.path.exists(file_path):
        logger.error(f"الملف غير موجود: {file_path}")
        raise ParsingError(f"الملف غير موجود: {file_path}")

    try:
        with open(file_path, "rb") as f:
            key_data = f.read()
    except (IOError, OSError) as e:
        logger.error(f"فشل قراءة الملف {file_path}: {e}")
        raise ParsingError(f"تعذّر قراءة الملف {file_path}: {e}") from e

    try:
        public_key = load_ssh_public_key(key_data)
    except (ValueError, Exception) as e:
        logger.error(f"الملف ليس مفتاح SSH عام صالح: {file_path}")
        raise ParsingError(f"الملف {file_path} ليس مفتاح SSH عام صالح: {e}") from e

    try:
        parts = key_data.decode().strip().split()
        comment = parts[2] if len(parts) >= 3 else "لا يوجد"
        key_type = parts[0] if len(parts) >= 1 else "غير معروف"
    except Exception as e:
        logger.warning(f"تعذّر استخراج التعليق من {file_path}: {e}")
        comment, key_type = "غير معروف", "غير معروف"

    result = {
        "source": file_path,
        "type": "SSH Public Key",
        "key_type_declared": key_type,
        "comment": comment,
        "is_rsa": isinstance(public_key, rsa.RSAPublicKey),
        "usage_type": "مصادقة (Authentication)",
    }

    if isinstance(public_key, rsa.RSAPublicKey):
        numbers = public_key.public_numbers()
        result["algorithm"] = "RSA"
        result["key_size"] = public_key.key_size
        result["public_exponent_e"] = numbers.e
        result["modulus_n_digits"] = len(str(numbers.n))
        result["modulus_n_preview"] = str(numbers.n)[:50] + "..."
        logger.info(f"تم تحليل مفتاح SSH-RSA بنجاح: {file_path} (حجم المفتاح: {public_key.key_size} بت)")
    else:
        result["algorithm"] = type(public_key).__name__
        result["key_size"] = "N/A"
        logger.info(f"تم تحليل مفتاح SSH غير RSA ({type(public_key).__name__}): {file_path}")

    return result


def print_report(key_info: dict):
    print("=" * 50)
    print("تقرير فحص مفتاح SSH")
    print("=" * 50)
    for key, value in key_info.items():
        print(f"{key}: {value}")
    print("=" * 50)


if __name__ == "__main__":
    try:
        key_info = parse_ssh_key("data/samples/sample_ssh_key.pub")
        print_report(key_info)
    except ParsingError as e:
        logger.error(f"فشل التحليل: {e}")
        print(f"خطأ: {e}")
