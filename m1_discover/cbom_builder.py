"""
M1 - وحدة الاكتشاف
CBOM Builder: يجمع نتائج كل الـ parsers (شهادات، SSH، JWT، كود) بملف CBOM واحد
"""

import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from cert_parser import parse_certificate
from ssh_parser import parse_ssh_key
from jwt_parser import parse_jwt
from code_parser import parse_code_file


def build_cbom(sources: dict) -> list:
    """
    ياخذ dictionary فيه مسارات الملفات حسب النوع، ويرجع قائمة موحّدة من الأصول (CBOM)
    sources = {
        "certificates": [...], "ssh_keys": [...], "jwt_tokens": [...], "code_files": [...]
    }
    """
    cbom = []
    asset_id = 1

    for cert_path in sources.get("certificates", []):
        try:
            info = parse_certificate(cert_path)
            info["asset_id"] = f"ASSET-{asset_id:03d}"
            cbom.append(info)
            asset_id += 1
        except Exception as e:
            print(f"تحذير: فشل تحليل {cert_path}: {e}")

    for ssh_path in sources.get("ssh_keys", []):
        try:
            info = parse_ssh_key(ssh_path)
            info["asset_id"] = f"ASSET-{asset_id:03d}"
            cbom.append(info)
            asset_id += 1
        except Exception as e:
            print(f"تحذير: فشل تحليل {ssh_path}: {e}")

    for jwt_path in sources.get("jwt_tokens", []):
        try:
            info = parse_jwt(jwt_path)
            info["asset_id"] = f"ASSET-{asset_id:03d}"
            cbom.append(info)
            asset_id += 1
        except Exception as e:
            print(f"تحذير: فشل تحليل {jwt_path}: {e}")

    for code_path in sources.get("code_files", []):
        try:
            info = parse_code_file(code_path)
            info["asset_id"] = f"ASSET-{asset_id:03d}"
            cbom.append(info)
            asset_id += 1
        except Exception as e:
            print(f"تحذير: فشل تحليل {code_path}: {e}")

    return cbom


def save_cbom(cbom: list, output_path: str):
    """يحفظ CBOM كملف JSON مقروء"""
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(cbom, f, ensure_ascii=False, indent=2)
    print(f"تم حفظ CBOM في: {output_path}")


def print_summary(cbom: list):
    """يطبع ملخص سريع عن كل الأصول المكتشفة"""
    print("=" * 60)
    print(f"ملخص CBOM - إجمالي الأصول المكتشفة: {len(cbom)}")
    print("=" * 60)
    for asset in cbom:
        asset_id = asset.get("asset_id", "N/A")
        asset_type = asset.get("type", "N/A")
        algorithm = asset.get("algorithm", asset.get("algorithm_declared", "N/A"))
        usage = asset.get("usage_type", "N/A")
        print(f"[{asset_id}] نوع: {asset_type} | خوارزمية: {algorithm} | استخدام: {usage}")
    print("=" * 60)


if __name__ == "__main__":
    sources = {
        "certificates": ["data/samples/sample_cert.pem"],
        "ssh_keys": ["data/samples/sample_ssh_key.pub"],
        "jwt_tokens": ["data/samples/sample_token.jwt"],
        "code_files": ["data/samples/sample_app_code.py"],
    }

    cbom = build_cbom(sources)
    print_summary(cbom)
    save_cbom(cbom, "data/cbom_output.json")
