import sqlite3
import unittest
from m6_ui.v2_extensions import (
    DB_PATH,
    analyze_source_ast,
    check_fermat_proximity,
    check_shared_primes,
    check_wiener_small_d,
)


class TestCryptoRadarV2(unittest.TestCase):
    def test_ast_no_false_positives_on_comments(self):
        safe_code = '''
# هذا تعليق يذكر MD5 و RSA و AES.MODE_ECB و SECRET_KEY للتوضيح فقط
description = "We migrated away from MD5 and 1024-bit RSA"
def add(a, b):
    return a + b
'''
        res = analyze_source_ast(safe_code, "safe_test.py", save=False)
        self.assertEqual(res["score"], 100)
        self.assertEqual(len(res["findings"]), 0)

    def test_ast_detects_all_crypto_flaws(self):
        vuln_code = '''
import hashlib, random
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA

JWT_SECRET = "HardcodedSecretValue2026"
h = hashlib.md5(b"test").hexdigest()
k = RSA.generate(1024)
c1 = AES.new(b"0"*16, AES.MODE_ECB)
c2 = AES.new(b"0"*16, AES.MODE_GCM, nonce=b"123456789012")
r = random.randint(1, 100)
'''
        res = analyze_source_ast(vuln_code, "vuln_test.py", save=True)
        cwes = {f["cwe"] for f in res["findings"]}
        self.assertIn("CWE-798", cwes)  # Hardcoded Secret
        self.assertIn("CWE-328", cwes)  # MD5
        self.assertIn("CWE-326", cwes)  # RSA < 2048
        self.assertIn("CWE-327", cwes)  # AES-ECB
        self.assertIn("CWE-329", cwes)  # Static Nonce
        self.assertIn("CWE-338", cwes)  # Insecure RNG
        self.assertEqual(res["cbom"]["bomFormat"], "CycloneDX")
        self.assertEqual(res["sarif"]["version"], "2.1.0")

    def test_rsa_audits(self):
        fermat = check_fermat_proximity(1000000016000000063)
        self.assertTrue(fermat["vulnerable"])

        wiener = check_wiener_small_d(17993, 90581)
        self.assertTrue(wiener["vulnerable"])

        gcd_res = check_shared_primes([3233, 3599])
        self.assertTrue(gcd_res["vulnerable"])

    def test_sqlite_history_persistence(self):
        conn = sqlite3.connect(DB_PATH)
        count = conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
        conn.close()
        self.assertGreaterEqual(count, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
