"""
M1 - وحدة الاكتشاف
Parser لتوكنات JWT: يفك ترميز الـ header ويحدد خوارزمية التوقيع
"""

import json
import base64


def decode_base64url(data: str) -> bytes:
    """فك ترميز base64url مع إضافة padding إذا لزم"""
    padding = "=" * (4 - len(data) % 4)
    return base64.urlsafe_b64decode(data + padding)


def parse_jwt(file_path: str) -> dict:
    """
    يقرأ ملف يحتوي توكن JWT ويرجع تفاصيل الـ header والـ payload
    """
    with open(file_path, "r") as f:
        token = f.read().strip()

    parts = token.split(".")
    if len(parts) != 3:
        return {"error": "التوكن غير صالح (لا يحتوي 3 أجزاء)"}

    header_raw, payload_raw, signature_raw = parts

    header = json.loads(decode_base64url(header_raw))
    payload = json.loads(decode_base64url(payload_raw))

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

    # تحذير أمني: التوكن يستخدم خوارزمية متماثلة (HMAC) بدل RSA
    if alg.startswith("HS"):
        result["warning"] = "يستخدم HMAC (متماثل) - تحقق من عدم وجود Algorithm Confusion"
    elif alg.startswith("RS") or alg.startswith("PS"):
        result["algorithm"] = "RSA"
        result["signature_scheme"] = alg

    return result


def print_report(jwt_info: dict):
    """يطبع تقرير مقروء بالعربي عن التوكن"""
    print("=" * 50)
    print("تقرير فحص توكن JWT")
    print("=" * 50)
    for key, value in jwt_info.items():
        print(f"{key}: {value}")
    print("=" * 50)


if __name__ == "__main__":
    jwt_info = parse_jwt("data/samples/sample_token.jwt")
    print_report(jwt_info)
