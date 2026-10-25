"""
M1 - مصدّر CycloneDX
يحوّل CBOM الداخلي لصيغة CycloneDX 1.6 القياسية (نفس الصيغة المستخدمة بأدوات IBM/PQCA وdotnet-cbom)
"""

import json
import os
import sys
import uuid
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils import get_logger

logger = get_logger("M1.cyclonedx_exporter")


def map_algorithm_to_cyclonedx(asset: dict) -> dict:
    """يحوّل معلومات الخوارزمية لصيغة cryptoProperties المعتمدة بـ CycloneDX"""
    algorithm = asset.get("algorithm", asset.get("algorithm_declared", "unknown"))
    is_rsa = asset.get("is_rsa", False)

    crypto_properties = {
        "assetType": "algorithm" if algorithm != "unknown" else "related-crypto-material",
    }

    if is_rsa:
        key_size = asset.get("key_size")
        crypto_properties["algorithmProperties"] = {
            "primitive": "pke",  # Public Key Encryption
            "parameterSetIdentifier": f"RSA-{key_size}" if isinstance(key_size, int) else "RSA",
            "executionEnvironment": "software-plain-ram",
            "implementationPlatform": "generic",
            "cryptoFunctions": ["keygen", "encrypt", "decrypt", "sign", "verify"],
        }
        if isinstance(key_size, int):
            crypto_properties["algorithmProperties"]["nistQuantumSecurityLevel"] = 0  # RSA = غير آمن كميًا

    return crypto_properties


def convert_asset_to_cyclonedx_component(asset: dict) -> dict:
    """يحوّل أصل واحد من CBOM الداخلي لمكوّن CycloneDX"""
    asset_id = asset.get("asset_id", str(uuid.uuid4()))
    asset_type = asset.get("type", "unknown")

    component = {
        "type": "cryptographic-asset",
        "bom-ref": asset_id,
        "name": asset_type,
        "description": f"مصدر: {asset.get('source', 'غير معروف')} | استخدام: {asset.get('usage_type', 'غير محدد')}",
        "cryptoProperties": map_algorithm_to_cyclonedx(asset),
    }

    return component


def export_to_cyclonedx(cbom_data: list, output_path: str, project_name: str = "CryptoRadar Scan") -> dict:
    """
    يصدّر CBOM الداخلي لملف CycloneDX 1.6 قياسي صالح
    """
    logger.info(f"بدء تصدير {len(cbom_data)} أصل لصيغة CycloneDX 1.6")

    components = [convert_asset_to_cyclonedx_component(asset) for asset in cbom_data]

    cyclonedx_bom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "CryptoRadar",
                        "version": "1.0.0",
                    }
                ]
            },
            "component": {
                "type": "application",
                "name": project_name,
                "bom-ref": "cryptoradar-scan-target",
            },
        },
        "components": components,
    }

    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(cyclonedx_bom, f, indent=2, ensure_ascii=False)

    logger.info(f"تم تصدير CycloneDX CBOM بنجاح: {output_path}")
    return cyclonedx_bom


def validate_basic_structure(cyclonedx_bom: dict) -> bool:
    """تحقق أساسي من بنية الملف (الحقول الإلزامية بـ CycloneDX)"""
    required_fields = ["bomFormat", "specVersion", "version", "components"]
    for field in required_fields:
        if field not in cyclonedx_bom:
            logger.error(f"حقل إلزامي مفقود بصيغة CycloneDX: {field}")
            return False

    if cyclonedx_bom["bomFormat"] != "CycloneDX":
        logger.error("bomFormat غير صحيح")
        return False

    for component in cyclonedx_bom["components"]:
        if component.get("type") != "cryptographic-asset":
            logger.warning(f"مكوّن بنوع غير متوقع: {component.get('type')}")

    logger.info("التحقق من بنية CycloneDX: ناجح ✅")
    return True


if __name__ == "__main__":
    data_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
    cbom_path = os.path.join(data_dir, "cbom_output.json")

    with open(cbom_path, "r", encoding="utf-8") as f:
        cbom_data = json.load(f)

    output_path = os.path.join(data_dir, "cbom_cyclonedx.json")
    cyclonedx_bom = export_to_cyclonedx(cbom_data, output_path, project_name="CryptoRadar Sample Scan")

    is_valid = validate_basic_structure(cyclonedx_bom)

    print("=" * 60)
    print("تقرير تصدير CycloneDX 1.6")
    print("=" * 60)
    print(f"عدد المكوّنات المصدَّرة: {len(cyclonedx_bom['components'])}")
    print(f"specVersion: {cyclonedx_bom['specVersion']}")
    print(f"serialNumber: {cyclonedx_bom['serialNumber']}")
    print(f"التحقق من البنية: {'✅ صالح' if is_valid else '❌ غير صالح'}")
    print(f"الملف المحفوظ: {output_path}")
    print("=" * 60)
