"""
M1 - وحدة الاكتشاف
Parser لتوكنات JWT - نسخة محسّنة بـ logging وerror handling
"""

import json
import base64
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils import get_logger, ParsingError

logger = get_logger("M1.jwt_parser")


def decode_base64url(data: str) -> bytes:
    padding = "=" * (4 - len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def parse_jwt(file_path: str) -> dict:
    logger.debug(f"بدء تحليل JWT: {file_path}")

    if not os.path.exists(file_path):
        logger.error(f"الملف غير موجود: {file_path}")
        raise ParsingError(f"الملف غير موجود: {file_path}")

    try:
        with open(file_path, "r") as f:
            token = f.read().strip()
    except (IOError, OSError) as e:
        logger.error(f"فشل قراءة الملف {file_path}: {e}")
        raise ParsingError(f"تعذّر قراءة الملف {file_path}: {e}") from e

    parts = token.split(".")
    if len(parts) != 3:
        logger.error(f"التوكن غير صالح بـ {file_path}: لا يحتوي 3 أجزاء")
        raise ParsingError(f"التوكن بالملف {file_path} غير صالح - لا يحتوي 3 أجزاء (header.payload.signature)")

    header_raw, payload_raw, signature_raw = parts

    try:
        header = json.loads(decode_base64url(header_raw))
        payload = json.loads(decode_base64url(payload_raw))
    except (ValueError, json.JSONDecodeError) as e:
        logger.error(f"فشل فك ترميز JWT بـ {file_path}: {e}")
        raise ParsingError(f"تعذّر فك ترميز التوكن بالملف {file_path}: {e}") from e

    alg = header.get("alg", "غير معروف")

    result = {
        "source": file_path,
        "type": "JWT Token",
        "header": header,
        "payload_keys": list(payload.keys()),
        "algorithm_declared": alg,
        "is_rsa_based": alg.startswith("RS"),
        "usage_type": "مصادقة / تفويض (Authentication/Authorization)",
    }

    if alg.startswith("HS"):
        result["warning"] = "يستخدم HMAC (متماثل) - تحقق من عدم وجود Algorithm Confusion"
        logger.warning(f"JWT بـ {file_path} يستخدم HMAC - خطر Algorithm Confusion محتمل")
    elif alg.startswith("RS") or alg.startswith("PS"):
        result["algorithm"] = "RSA"
        result["signature_scheme"] = alg

    logger.info(f"تم تحليل JWT بنجاح: {file_path} (الخوارزمية: {alg})")
    return result


def print_report(jwt_info: dict):
    print("=" * 50)
    print("تقرير فحص توكن JWT")
    print("=" * 50)
    for key, value in jwt_info.items():
        print(f"{key}: {value}")
    print("=" * 50)


if __name__ == "__main__":
    try:
        jwt_info = parse_jwt("data/samples/sample_token.jwt")
        print_report(jwt_info)
    except ParsingError as e:
        logger.error(f"فشل التحليل: {e}")
        print(f"خطأ: {e}")
