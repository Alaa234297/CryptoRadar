from cryptography.hazmat.primitives.asymmetric import rsa

# توليد مفتاح RSA عادي (سليم) بحجم 2048 بت
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048,
)

public_key = private_key.public_key()
public_numbers = public_key.public_numbers()

print("=== تفاصيل المفتاح ===")
print(f"حجم المفتاح (بالبت): {private_key.key_size}")
print(f"الأس العام (e): {public_numbers.e}")
print(f"المعامل (N) - أول 50 رقم فقط: {str(public_numbers.n)[:50]}...")
print(f"عدد أرقام N الكلي: {len(str(public_numbers.n))}")