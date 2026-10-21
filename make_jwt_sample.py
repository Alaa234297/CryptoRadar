"""
يولّد توكن JWT موقّع بـ RS256 كملف عينة لاختبار M1
"""

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

private_pem = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.TraditionalOpenSSL,
    encryption_algorithm=serialization.NoEncryption(),
)

public_key = private_key.public_key()
public_pem = public_key.public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo,
)

payload = {"user_id": 123, "role": "admin"}
token = jwt.encode(payload, private_pem, algorithm="RS256")

with open("data/samples/sample_token.jwt", "w") as f:
    f.write(token)

with open("data/samples/sample_jwt_public_key.pem", "wb") as f:
    f.write(public_pem)

print("تم إنشاء ملف JWT بنجاح:")
print("- data/samples/sample_token.jwt")
print("- data/samples/sample_jwt_public_key.pem")
print()
print("التوكن:")
print(token)
