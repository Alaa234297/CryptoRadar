"""10 vulnerable/fixed pairs. Flagged = at least one non-INFO finding."""
from m1_discover.ast_engine import scan_python_source_ast as scan

R = "import random, secrets\n"
H = "import hashlib, os\n"
E = "import os\n"
PAIRS = {
 "01 plain password": (E + 'password = "admin123"\n', E + 'password = os.environ["DB_PASSWORD"]\n'),
 "02 password in call": ('db.connect(password="admin123")\n', E + 'db.connect(password=os.environ["DB_PASSWORD"])\n'),
 "03 password in dict": ('cfg = {"password": "admin123"}\n', E + 'cfg = {"password": os.environ["DB_PASSWORD"]}\n'),
 "04 secret with suffix": ('password_prefix = "Summer2026!"\n', E + 'password_prefix = os.environ["P"]\n'),
 "05 md5 password": (H + 'h = hashlib.md5(password).hexdigest()\n', H + 'h = hashlib.pbkdf2_hmac("sha256", password, os.urandom(16), 600000)\n'),
 "06 random token": (R + 'token = random.randint(0, 999999)\n', R + 'token = secrets.randbelow(1000000)\n'),
 "07 activation code": (R + 'activation_code = random.randint(1000, 9999)\n', R + 'activation_code = secrets.randbelow(9000)\n'),
 "08 via helper": (R + 'def make():\n    return random.random()\ntoken = make()\n', R + 'def make():\n    return secrets.token_hex(16)\ntoken = make()\n'),
 "09 self attribute": (R + 'class U:\n    def set(self):\n        self.reset_token = str(random.random())\n', R + 'class U:\n    def set(self):\n        self.reset_token = secrets.token_hex(16)\n'),
 "10 unknown wrapper": (R + 'token = encode_it(random.getrandbits(64))\n', R + 'token = encode_it(secrets.randbits(64))\n'),
}

def flagged(code):
    return any(f["severity"] != "INFO" for f in scan(code, "t.py")["findings"])

caught = noisy = 0
for name, (bad, good) in PAIRS.items():
    b, g = flagged(bad), flagged(good)
    caught += b
    noisy += g
    print(f"{name:24} vulnerable={'FLAGGED' if b else 'MISSED':8} fixed={'FLAGGED' if g else 'clean'}")
print(f"Caught {caught}/10 | False alarms on fixed {noisy}/10")
