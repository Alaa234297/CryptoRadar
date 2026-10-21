
from cryptography.hazmat.primitives.asymmetric import rsa

# توليد مفتاح RSA داخل كود تطبيق حقيقي
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
print("Key generated")
