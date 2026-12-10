import math
import secrets
import time
from pathlib import Path
from m6_ui.quantum_arena import _generate_rsa_keypair, _real_fermat_attack, _real_wiener_attack
from scanner_cli import scan_repository

def run_attack_benchmarks(samples_per_type: int = 15):
    cases = [
        ("RSA-512 (Fermat Close Primes)", 512, "fermat_close_primes", "fermat"),
        ("RSA-1024 (Fermat Close Primes)", 1024, "fermat_close_primes", "fermat"),
        ("RSA-512 (Wiener Low-d)", 512, "wiener_low_d", "wiener"),
        ("RSA-1024 (Wiener Low-d)", 1024, "wiener_low_d", "wiener"),
        ("RSA-1024 (Standard Strong Primes - Control)", 1024, "shor_rsa_1024", "fermat"),
    ]
    rows = []
    for label, bits, vuln, atk in cases:
        success = 0
        times_ms = []
        for _ in range(samples_per_type):
            kp = _generate_rsa_keypair(bits, vuln)
            t0 = time.perf_counter()
            if atk == "fermat":
                res = _real_fermat_attack(kp["n"], max_steps=50000)
            else:
                res = _real_wiener_attack(kp["e"], kp["n"])
            dt = (time.perf_counter() - t0) * 1000
            times_ms.append(dt)
            if res is not None:
                success += 1
        rate = round((success / samples_per_type) * 100, 1)
        avg_ms = round(sum(times_ms) / len(times_ms), 2)
        rows.append((label, samples_per_type, success, f"{rate}%", f"{avg_ms} ms"))
    return rows

def run_scanner_precision_eval():
    tmp_dir = Path("reports/_eval_samples")
    tmp_dir.mkdir(parents=True, exist_ok=True)
    # 3 vulnerable files (Ground Truth Positive) + 2 safe PQC/AES-256 files (Ground Truth Negative)
    (tmp_dir / "vuln_rsa.py").write_text("from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\n")
    (tmp_dir / "vuln_ecc.py").write_text("from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.SECP256R1())\n")
    (tmp_dir / "vuln_md5.py").write_text("import hashlib\nh = hashlib.md5(b'test').hexdigest()\n")
    (tmp_dir / "safe_aes.py").write_text("import hashlib\nh = hashlib.sha256(b'ok').hexdigest()\n")
    (tmp_dir / "safe_pqc.py").write_text("# NIST FIPS 203 ML-KEM-768 compliant module\nalg = 'ML-KEM-768'\n")

    findings = scan_repository(tmp_dir)
    flagged_files = {Path(f["file"]).name for f in findings}
    positives = {"vuln_rsa.py", "vuln_ecc.py", "vuln_md5.py"}
    negatives = {"safe_aes.py", "safe_pqc.py"}

    tp = len(flagged_files & positives)
    fp = len(flagged_files & negatives)
    fn = len(positives - flagged_files)
    tn = len(negatives - flagged_files)

    precision = round(tp / (tp + fp) * 100, 1) if (tp + fp) else 0.0
    recall = round(tp / (tp + fn) * 100, 1) if (tp + fn) else 0.0
    return {"TP": tp, "FP": fp, "FN": fn, "TN": tn, "Precision": f"{precision}%", "Recall": f"{recall}%"}

if __name__ == "__main__":
    atk_rows = run_attack_benchmarks(15)
    det_metrics = run_scanner_precision_eval()

    md = [
        "# CryptoRadar Experimental Evaluation Results\n",
        "## 1. Cryptanalytic Attack Benchmarks (M2 Engine)\n",
        "| Test Case | Samples | Broken | Success Rate | Avg Execution Time |",
        "| :--- | :---: | :---: | :---: | :---: |",
    ]
    for r in atk_rows:
        md.append(f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {r[4]} |")

    md.extend([
        "\n## 2. Static AST/Lexical Detection Accuracy (M1 Engine)\n",
        f"- **True Positives (TP):** {det_metrics['TP']} / 3",
        f"- **False Positives (FP):** {det_metrics['FP']} / 2",
        f"- **False Negatives (FN):** {det_metrics['FN']} / 3",
        f"- **Precision:** {det_metrics['Precision']} | **Recall:** {det_metrics['Recall']}\n",
        "## 3. Scope & Scientific Limitations",
        "- Classical attacks (Fermat, Wiener) execute real arbitrary-precision arithmetic on live generated RSA moduli.",
        "- The 3D Quantum Arena is an educational threat-visualization model estimating logical/physical qubit overhead based on surface-code literature, not a gate-level quantum circuit simulator.",
    ])

    report_text = "\n".join(md)
    Path("reports/evaluation_results.md").write_text(report_text, encoding="utf-8")
    print(report_text)

# === Extended 30-Sample M1 Benchmark ===
import tempfile
from pathlib import Path
from scanner_cli import scan_repository

CORPUS = [
    # --- 15 Vulnerable Samples (expected=True) ---
    ("v01_rsa_2048.py", "Explicit API", True, "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\n"),
    ("v02_rsa_1024.py", "Explicit API", True, "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n"),
    ("v03_ec_p256.py", "Explicit API", True, "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.SECP256R1())\n"),
    ("v04_ec_p384.py", "Explicit API", True, "from cryptography.hazmat.primitives.asymmetric import ec\nk = ec.generate_private_key(ec.SECP384R1())\n"),
    ("v05_dsa_2048.py", "Explicit API", True, "from cryptography.hazmat.primitives.asymmetric import dsa\nk = dsa.generate_private_key(key_size=2048)\n"),
    ("v06_dh_2048.py", "Explicit API", True, "from cryptography.hazmat.primitives.asymmetric import dh\np = dh.generate_parameters(generator=2, key_size=2048)\n"),
    ("v07_md5.py", "Explicit API", True, "import hashlib\nd = hashlib.md5(b'token').hexdigest()\n"),
    ("v08_sha1.py", "Explicit API", True, "import hashlib\nd = hashlib.sha1(b'payload').hexdigest()\n"),
    ("v09_pycryptodome_rsa.py", "Explicit API", True, "from Crypto.PublicKey import RSA\nk = RSA.generate(2048)\n"),
    ("v10_pkcs1v15.py", "Explicit API", True, "from cryptography.hazmat.primitives.asymmetric import padding\np = padding.PKCS1v15()\n"),
    ("v11_alias_hashlib.py", "Aliased/Indirect", True, "import hashlib as h\nd = h.md5(b'secret').hexdigest()\n"),
    ("v12_alias_rsa.py", "Aliased/Indirect", True, "from cryptography.hazmat.primitives.asymmetric import rsa as r\nk = r.generate_private_key(65537, 2048)\n"),
    ("v13_hashlib_new_sha1.py", "Aliased/Indirect", True, "import hashlib\nd = hashlib.new('sha1', b'abc').hexdigest()\n"),
    ("v14_dynamic_getattr.py", "Dynamic/Obfuscated", True, "import hashlib\nfn = getattr(hashlib, 'm' + 'd5')\nd = fn(b'secret').hexdigest()\n"),
    ("v15_dynamic_import.py", "Dynamic/Obfuscated", True, "import importlib\nmod = importlib.import_module('cryptography.hazmat.primitives.asymmetric.' + 'rsa')\nk = mod.generate_private_key(65537, 2048)\n"),
    # --- 15 Safe Samples (expected=False) ---
    ("s01_ml_kem_768.py", "Safe Modern/PQC", False, "import oqs\nkem = oqs.KeyEncapsulation('ML-KEM-768')\n"),
    ("s02_ml_dsa_65.py", "Safe Modern/PQC", False, "import oqs\nsig = oqs.Signature('ML-DSA-65')\n"),
    ("s03_ml_kem_1024.py", "Safe Modern/PQC", False, "import oqs\nkem = oqs.KeyEncapsulation('ML-KEM-1024')\n"),
    ("s04_sha256.py", "Safe Modern/PQC", False, "import hashlib\nd = hashlib.sha256(b'data').hexdigest()\n"),
    ("s05_sha512.py", "Safe Modern/PQC", False, "import hashlib\nd = hashlib.sha512(b'data').hexdigest()\n"),
    ("s06_sha3_256.py", "Safe Modern/PQC", False, "import hashlib\nd = hashlib.sha3_256(b'data').hexdigest()\n"),
    ("s07_blake2b.py", "Safe Modern/PQC", False, "import hashlib\nd = hashlib.blake2b(b'data').hexdigest()\n"),
    ("s08_aesgcm.py", "Safe Modern/PQC", False, "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\nk = AESGCM.generate_key(bit_length=256)\n"),
    ("s09_chacha20.py", "Safe Modern/PQC", False, "from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305\nk = ChaCha20Poly1305.generate_key()\n"),
    ("s10_secrets.py", "Safe Modern/PQC", False, "import secrets\nt = secrets.token_hex(32)\n"),
    ("s11_comment_rsa.py", "Comments/Strings", False, "# Migration note: replaced legacy RSA with ML-KEM-768\nimport oqs\nkem = oqs.KeyEncapsulation('ML-KEM-768')\n"),
    ("s12_docstring_md5.py", "Comments/Strings", False, '"""Policy: MD5 and SHA1 are prohibited."""\nimport hashlib\nd = hashlib.sha256(b"ok").hexdigest()\n'),
    ("s13_string_ecc.py", "Comments/Strings", False, 'POLICY = "Do not deploy ECC or RSA in production"\nprint(POLICY)\n'),
    ("s14_hmac_sha256.py", "Safe Modern/PQC", False, "import hmac, hashlib\nm = hmac.new(b'k', b'msg', hashlib.sha256).hexdigest()\n"),
    ("s15_pbkdf2_sha256.py", "Safe Modern/PQC", False, "import hashlib\ndk = hashlib.pbkdf2_hmac('sha256', b'pw', b'salt', 200000)\n"),
]

def run_m1_extended():
    tp = fp = tn = fn = 0
    fp_files, fn_files = [], []
    cat_stats = {}

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        for name, cat, expected, code in CORPUS:
            (tmp_path / name).write_text(code, encoding="utf-8")
            cat_stats.setdefault(cat, {"total": 0, "correct": 0})
            cat_stats[cat]["total"] += 1

        findings = scan_repository(tmp_path)
        flagged = {Path(f["file"]).name for f in findings}

        for name, cat, expected, _ in CORPUS:
            detected = name in flagged
            if expected and detected:
                tp += 1; cat_stats[cat]["correct"] += 1
            elif not expected and not detected:
                tn += 1; cat_stats[cat]["correct"] += 1
            elif not expected and detected:
                fp += 1; fp_files.append(name)
            else:
                fn += 1; fn_files.append(name)

    prec = (tp / (tp + fp) * 100) if (tp + fp) else 0.0
    rec = (tp / (tp + fn) * 100) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0

    lines = [
        "## 2. Extended Static AST/Lexical Detection Benchmark (M1 — 30-Sample Corpus)",
        "",
        "| Metric | Result |",
        "| :--- | :---: |",
        f"| Total Samples Evaluated | 30 (15 Vulnerable, 15 Safe) |",
        f"| True Positives (TP) / False Negatives (FN) | {tp} / {fn} |",
        f"| True Negatives (TN) / False Positives (FP) | {tn} / {fp} |",
        f"| **Precision** | **{prec:.1f}%** |",
        f"| **Recall** | **{rec:.1f}%** |",
        f"| **F1-Score** | **{f1:.1f}%** |",
        "",
        "### Breakdown by Category",
        "| Sample Category | Samples | Correctly Classified | Accuracy |",
        "| :--- | :---: | :---: | :---: |",
    ]
    for cat, st in cat_stats.items():
        acc = st["correct"] / st["total"] * 100
        lines.append(f"| {cat} | {st['total']} | {st['correct']} | {acc:.1f}% |")

    lines.append("")
    lines.append(f"- **False Positives ({fp}):** {', '.join(fp_files) if fp_files else 'None'}")
    lines.append(f"- **False Negatives ({fn}):** {', '.join(fn_files) if fn_files else 'None'}")
    section_md = "\n".join(lines) + "\n"

    report_path = Path("reports/evaluation_results.md")
    if report_path.exists():
        content = report_path.read_text(encoding="utf-8")
        start = content.find("## 2.")
        end = content.find("## 3.")
        if start != -1 and end != -1:
            updated = content[:start] + section_md + "\n" + content[end:]
            report_path.write_text(updated, encoding="utf-8")
    import shutil; shutil.rmtree("reports/_eval_samples", ignore_errors=True)
    print(section_md)

if __name__ == "__main__":
    run_m1_extended()
