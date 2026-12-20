import json
import subprocess
import tempfile
import time
from pathlib import Path
from m6_ui.v2_extensions import analyze_source_ast

BANDIT_CRYPTO_IDS = {
    "B303", "B304", "B305", "B311", "B323", "B324",
    "B413", "B501", "B502", "B503", "B504", "B505", "B508", "B509",
}

def run_cryptoradar_on_file(file_path: Path):
    code = file_path.read_text(encoding="utf-8", errors="ignore")
    t0 = time.perf_counter()
    res = analyze_source_ast(code, str(file_path), save=False)
    elapsed_ms = (time.perf_counter() - t0) * 1000
    findings = []
    if isinstance(res, dict) and "sarif" in res:
        runs = res["sarif"].get("runs", [])
        if runs:
            findings = runs[0].get("results", [])
    return findings, elapsed_ms

def run_bandit_on_target(target_path: Path):
    t0 = time.perf_counter()
    proc = subprocess.run(
        ["bandit", "-r", str(target_path), "-f", "json", "-q"],
        capture_output=True,
        text=True,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000
    try:
        data = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        data = {}
    all_hits = data.get("results", [])
    crypto_hits = [r for r in all_hits if r.get("test_id") in BANDIT_CRYPTO_IDS]
    return crypto_hits, all_hits, elapsed_ms

def calc_metrics(rows, key):
    tp = sum(1 for r in rows if r["expected_vuln"] and r[key])
    fp = sum(1 for r in rows if not r["expected_vuln"] and r[key])
    fn = sum(1 for r in rows if r["expected_vuln"] and not r[key])
    tn = sum(1 for r in rows if not r["expected_vuln"] and not r[key])
    prec = tp / (tp + fp) * 100 if (tp + fp) else 0.0
    rec = tp / (tp + fn) * 100 if (tp + fn) else 0.0
    f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
    return {"TP": tp, "FP": fp, "FN": fn, "TN": tn, "precision": round(prec, 1), "recall": round(rec, 1), "f1": round(f1, 1)}

def run_probes():
    probes = [
        # --- 7 CLEAN CONTROLS ---
        {"name": "01_nist_ml_dsa_clean", "expect_vuln": False,
         "code": 'algo = "ML-DSA-65"\nkem = "ML-KEM-768"\nprint(algo, kem)\n'},
        {"name": "02_comment_string_clean", "expect_vuln": False,
         "code": '# Avoid RSA-1024 and md5 in production\nNOTE = "Do not use sha1"\n'},
        {"name": "03_sha256_direct_clean", "expect_vuln": False,
         "code": 'import hashlib\nd = hashlib.sha256(b"hello").hexdigest()\n'},
        {"name": "04_getattr_sha256_clean", "expect_vuln": False,
         "code": 'import hashlib\nfn = getattr(hashlib, "sha" + "256")\nd = fn(b"hello").hexdigest()\n'},
        {"name": "05_hashlib_new_sha256_clean", "expect_vuln": False,
         "code": 'import hashlib\nh = hashlib.new("sha256", b"hello")\n'},
        {"name": "06_rsa_3072_clean", "expect_vuln": False,
         "code": 'from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=3072)\n'},
        {"name": "07_secrets_rng_clean", "expect_vuln": False,
         "code": 'import secrets\ntok = secrets.token_urlsafe(32)\n'},
        # --- 7 VULNERABLE CASES ---
        {"name": "08_direct_md5_vuln", "expect_vuln": True,
         "code": 'import hashlib\nd = hashlib.md5(b"hello").hexdigest()\n'},
        {"name": "09_aliased_sha1_vuln", "expect_vuln": True,
         "code": 'from hashlib import sha1 as s\nd = s(b"hello").hexdigest()\n'},
        {"name": "10_getattr_concat_md5_vuln", "expect_vuln": True,
         "code": 'import hashlib\nfn = getattr(hashlib, "m" + "d5")\nd = fn(b"hello").hexdigest()\n'},
        {"name": "11_multiline_taint_sha1_vuln", "expect_vuln": True,
         "code": 'import hashlib\np1 = "sh"\np2 = "a1"\nalg = p1 + p2\nfn = getattr(hashlib, alg)\nd = fn(b"hello").hexdigest()\n'},
        {"name": "12_importlib_concat_md5_vuln", "expect_vuln": True,
         "code": 'import importlib\nh = importlib.import_module("hash" + "lib")\nd = h.md5(b"hello").hexdigest()\n'},
        {"name": "13_hashlib_new_md5_vuln", "expect_vuln": True,
         "code": 'import hashlib\nh = hashlib.new("m" + "d5", b"hello")\n'},
        {"name": "14_rsa_1024_vuln", "expect_vuln": True,
         "code": 'from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(public_exponent=65537, key_size=1024)\n'},
    ]
    limit_probe = {
        "name": "L1_runtime_argv_limit",
        "code": 'import hashlib, sys\nfn = getattr(hashlib, sys.argv[1])\nd = fn(b"hello").hexdigest()\n',
    }

    rows = []
    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)
        for p in probes:
            (tmp / f"{p['name']}.py").write_text(p["code"], encoding="utf-8")
        (tmp / f"{limit_probe['name']}.py").write_text(limit_probe["code"], encoding="utf-8")

        b_crypto, _, b_ms = run_bandit_on_target(tmp)
        b_map = {}
        for r in b_crypto:
            b_map.setdefault(Path(r.get("filename", "")).name, []).append(r.get("test_id"))

        print("\n=== [A] Balanced 14-Probe Benchmark (7 CLEAN + 7 VULN) ===")
        print(f"{'Probe':<32} {'Exp':<6} {'CR M1':<10} {'Bandit':<10} {'Bandit IDs'}")
        print("-" * 78)
        for p in probes:
            fpath = tmp / f"{p['name']}.py"
            cr_f, cr_ms = run_cryptoradar_on_file(fpath)
            cr_flag = len(cr_f) > 0
            b_ids = b_map.get(fpath.name, [])
            b_flag = len(b_ids) > 0
            print(f"{p['name']:<32} {'VULN' if p['expect_vuln'] else 'CLEAN':<6} {'FLAGGED' if cr_flag else 'CLEAN':<10} {'FLAGGED' if b_flag else 'CLEAN':<10} {','.join(b_ids) or '-'}")
            rows.append({
                "probe": p["name"],
                "expected_vuln": p["expect_vuln"],
                "cryptoradar_flagged": cr_flag,
                "bandit_crypto_flagged": b_flag,
                "bandit_ids": b_ids,
                "cryptoradar_ms": round(cr_ms, 2),
            })

        lim_f, _ = run_cryptoradar_on_file(tmp / f"{limit_probe['name']}.py")
        lim_b = b_map.get(f"{limit_probe['name']}.py", [])
        print("-" * 78)
        print(f"[Theoretical Limit — Excluded from F1] {limit_probe['name']}: CR={'FLAGGED' if lim_f else 'CLEAN'} | Bandit={'FLAGGED' if lim_b else 'CLEAN'} (runtime input / Rice's theorem)")

        cr_m = calc_metrics(rows, "cryptoradar_flagged")
        b_m = calc_metrics(rows, "bandit_crypto_flagged")
        print(f"\nCryptoRadar M1 -> TP={cr_m['TP']} FP={cr_m['FP']} FN={cr_m['FN']} TN={cr_m['TN']} | P={cr_m['precision']}% R={cr_m['recall']}% F1={cr_m['f1']}%")
        print(f"Bandit Crypto  -> TP={b_m['TP']} FP={b_m['FP']} FN={b_m['FN']} TN={b_m['TN']} | P={b_m['precision']}% R={b_m['recall']}% F1={b_m['f1']}%")
        print(f"(Note: Bandit scan time {b_ms:.1f} ms includes CLI subprocess startup overhead.)")

    return {"probes": rows, "metrics": {"cryptoradar_m1": cr_m, "bandit_crypto": b_m},
            "runtime_limit_probe": {"name": limit_probe["name"], "cryptoradar_flagged": bool(lim_f), "bandit_flagged": bool(lim_b)}}

def run_samples():
    samples_dir = Path("samples")
    py_files = sorted(samples_dir.rglob("*.py")) if samples_dir.exists() else []
    if not py_files:
        return None
    cr_per_file, cr_total_ms = {}, 0.0
    for f in py_files:
        hits, ms = run_cryptoradar_on_file(f)
        cr_total_ms += ms
        cr_per_file[f.name] = len(hits)
    b_crypto, b_all, b_ms = run_bandit_on_target(samples_dir)
    b_per_file = {}
    for r in b_crypto:
        b_per_file.setdefault(Path(r.get("filename", "")).name, []).append(r.get("test_id"))
    print("\n=== [B] Repository Corpus: samples/ ===")
    for f in py_files:
        print(f"  {f.name:<28} CR={cr_per_file[f.name]} | Bandit={len(b_per_file.get(f.name, []))} ({','.join(b_per_file.get(f.name, [])) or '-'})")
    return {"files": len(py_files), "cryptoradar_per_file": cr_per_file, "bandit_per_file": b_per_file,
            "cryptoradar_ms": round(cr_total_ms, 2), "bandit_ms": round(b_ms, 2), "bandit_all_hits": len(b_all)}

if __name__ == "__main__":
    report = {"suite": "14-probe balanced CryptoRadar M1 vs Bandit", "probes_result": run_probes(), "samples_result": run_samples()}
    Path("benchmark_bandit_report.json").write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print("\n[+] Saved benchmark_bandit_report.json")
