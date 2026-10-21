"""
سكربت لإنشاء ملفات عينة (شهادة X.509، مفتاح SSH، سكربت كود)
تُستخدم لاحقًا لاختبار وحدة M1 (الاكتشاف)
"""

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
import datetime
import os

os.makedirs("data/samples", exist_ok=True)

# ===== 1. توليد مفتاح RSA سليم (2048 بت) =====
private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

# ===== 2. بناء شهادة X.509 ذاتية التوقيع (self-signed) =====
subject = issuer = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, "JO"),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CryptoRadar Test"),
    x509.NameAttribute(NameOID.COMMON_NAME, "test.cryptoradar.local"),
])

cert = (
    x509.CertificateBuilder()
    .subject_name(subject)
    .issuer_name(issuer)
    .public_key(private_key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(datetime.datetime.utcnow())
    .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))
    .sign(private_key, hashes.SHA256())
)

# حفظ الشهادة بصيغة PEM
with open("data/samples/sample_cert.pem", "wb") as f:
    f.write(cert.public_bytes(serialization.Encoding.PEM))

# حفظ المفتاح الخاص (للاختبار فقط، مش للاستخدام الحقيقي)
with open("data/samples/sample_private_key.pem", "wb") as f:
    f.write(private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ))

# ===== 3. حفظ المفتاح العام بصيغة SSH =====
public_key = private_key.public_key()
ssh_public = public_key.public_bytes(
    encoding=serialization.Encoding.OpenSSH,
    format=serialization.PublicFormat.OpenSSH,
)
with open("data/samples/sample_ssh_key.pub", "wb") as f:
    f.write(ssh_public)

# ===== 4. إنشاء سكربت Python عينة فيه RSA =====
sample_code = '''
from cryptography.hazmat.primitives.asymmetric import rsa

# توليد مفتاح RSA داخل كود تطبيق حقيقي
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
print("Key generated")
'''
with open("data/samples/sample_app_code.py", "w") as f:
    f.write(sample_code)

print("تم إنشاء الملفات العينة بنجاح:")
print("- data/samples/sample_cert.pem")
print("- data/samples/sample_private_key.pem")
print("- data/samples/sample_ssh_key.pub")
print("- data/samples/sample_app_code.py")