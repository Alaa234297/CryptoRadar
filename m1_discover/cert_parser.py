"""
M1 - وحدة الاكتشاف
Parser لشهادات X.509: يستخرج تفاصيل المفتاح العام وبيانات الشهادة
"""

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import rsa


def parse_certificate(file_path: str) -> dict:
    """
    يقرأ ملف شهادة X.509 (PEM) ويرجع تفاصيله كـ dictionary
    """
    with open(file_path, "rb") as f:
        cert_data = f.read()

    cert = x509.load_pem_x509_certificate(cert_data)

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

    # لو المفتاح RSA، نستخرج تفاصيله الإضافية
    if isinstance(public_key, rsa.RSAPublicKey):
        numbers = public_key.public_numbers()
        result["algorithm"] = "RSA"
        result["key_size"] = public_key.key_size
        result["public_exponent_e"] = numbers.e
        result["modulus_n_digits"] = len(str(numbers.n))
        result["modulus_n_preview"] = str(numbers.n)[:50] + "..."

        # تصنيف أولي لنوع الاستخدام بناءً على Key Usage extension (إن وجد)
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
    else:
        result["algorithm"] = type(public_key).__name__
        result["key_size"] = "N/A"

    return result


def print_report(cert_info: dict):
    """يطبع تقرير مقروء بالعربي عن الشهادة"""
    print("=" * 50)
    print("تقرير فحص الشهادة")
    print("=" * 50)
    for key, value in cert_info.items():
        print(f"{key}: {value}")
    print("=" * 50)


if __name__ == "__main__":
    cert_info = parse_certificate("data/samples/sample_cert.pem")
    print_report(cert_info)