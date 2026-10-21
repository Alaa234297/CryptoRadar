cat > m1_discover/ssh_parser.py << 'PYEOF'
"""
M1 - وحدة الاكتشاف
Parser لمفاتيح SSH العامة: يستخرج تفاصيل المفتاح العام من ملفات .pub
"""

from cryptography.hazmat.primitives.serialization import load_ssh_public_key
from cryptography.hazmat.primitives.asymmetric import rsa


def parse_ssh_key(file_path: str) -> dict:
    """
    يقرأ ملف مفتاح SSH عام (.pub) ويرجع تفاصيله كـ dictionary
    """
    with open(file_path, "rb") as f:
        key_data = f.read()

    public_key = load_ssh_public_key(key_data)

    parts = key_data.decode().strip().split()
    comment = parts[2] if len(parts) >= 3 else "لا يوجد"
    key_type = parts[0] if len(parts) >= 1 else "غير معروف"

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
    else:
        result["algorithm"] = type(public_key).__name__
        result["key_size"] = "N/A"

    return result


def print_report(key_info: dict):
    print("=" * 50)
    print("تقرير فحص مفتاح SSH")
    print("=" * 50)
    for key, value in key_info.items():
        print(f"{key}: {value}")
    print("=" * 50)


if __name__ == "__main__":
    key_info = parse_ssh_key("data/samples/sample_ssh_key.pub")
    print_report(key_info)
PYEOF