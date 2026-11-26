from cryptography.hazmat.primitives.asymmetric import rsa

def generate_user_token():
    print("Generating keys...")
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=1024
    )
    return private_key
