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
