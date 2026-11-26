from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes

def do_crypto_stuff():
    # استخدام خوارزمية هاش ضعيفة
    digest = hashes.Hash(hashes.SHA1())
    
    # استخدام مفاتيح منحنيات إهليلجية
    private_key = ec.generate_private_key(ec.SECP256R1())
    
    return digest, private_key
