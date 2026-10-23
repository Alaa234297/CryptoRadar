"""
M1 - وحدة الاكتشاف
Parser لكود Python - نسخة محسّنة بـ logging وerror handling
"""

import ast
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils import get_logger, ParsingError

logger = get_logger("M1.code_parser")


class RSAUsageDetector(ast.NodeVisitor):
    def __init__(self):
        self.findings = []

    def visit_Call(self, node):
        call_name = self._get_call_name(node.func)
        rsa_indicators = ["generate_private_key", "RSA.generate", "rsa.generate_private_key"]
        if call_name and any(indicator in call_name for indicator in rsa_indicators):
            key_size = self._extract_key_size(node)
            self.findings.append({
                "line": node.lineno,
                "call": call_name,
                "key_size_found": key_size,
            })
        self.generic_visit(node)

    def _get_call_name(self, func_node) -> str:
        if isinstance(func_node, ast.Attribute):
            value_name = self._get_call_name(func_node.value)
            return f"{value_name}.{func_node.attr}" if value_name else func_node.attr
        elif isinstance(func_node, ast.Name):
            return func_node.id
        return ""

    def _extract_key_size(self, call_node):
        for keyword in call_node.keywords:
            if keyword.arg in ("key_size", "bits"):
                if isinstance(keyword.value, ast.Constant):
                    return keyword.value.value
        return "غير محدد"


def parse_code_file(file_path: str) -> dict:
    logger.debug(f"بدء تحليل كود Python: {file_path}")

    if not os.path.exists(file_path):
        logger.error(f"الملف غير موجود: {file_path}")
        raise ParsingError(f"الملف غير موجود: {file_path}")

    try:
        with open(file_path, "r", encoding="utf-8") as f:
            source_code = f.read()
    except (IOError, OSError) as e:
        logger.error(f"فشل قراءة الملف {file_path}: {e}")
        raise ParsingError(f"تعذّر قراءة الملف {file_path}: {e}") from e

    try:
        tree = ast.parse(source_code, filename=file_path)
    except SyntaxError as e:
        logger.error(f"خطأ صياغي بكود Python بـ {file_path}: {e}")
        raise ParsingError(f"الملف {file_path} يحتوي خطأ صياغي ولا يمكن تحليله: {e}") from e

    detector = RSAUsageDetector()
    detector.visit(tree)

    result = {
        "source": file_path,
        "type": "Python Source Code",
        "rsa_usages_found": len(detector.findings),
        "findings": detector.findings,
        "usage_type": "توليد مفاتيح (Key Generation)" if detector.findings else "لا يوجد",
    }

    logger.info(f"تم تحليل {file_path}: {len(detector.findings)} استخدام RSA مكتشف")
    return result


def print_report(code_info: dict):
    print("=" * 50)
    print("تقرير فحص كود Python")
    print("=" * 50)
    print(f"المصدر: {code_info['source']}")
    print(f"عدد استخدامات RSA المكتشفة: {code_info['rsa_usages_found']}")
    for finding in code_info["findings"]:
        print(f"  - السطر {finding['line']}: {finding['call']} (حجم المفتاح: {finding['key_size_found']})")
    print(f"نوع الاستخدام: {code_info['usage_type']}")
    print("=" * 50)


if __name__ == "__main__":
    try:
        code_info = parse_code_file("data/samples/sample_app_code.py")
        print_report(code_info)
    except ParsingError as e:
        logger.error(f"فشل التحليل: {e}")
        print(f"خطأ: {e}")
