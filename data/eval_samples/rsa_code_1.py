import rsa as rsa_lib
k = rsa_lib.generate_private_key(public_exponent=65537, key_size=1024)
