# CryptoRadar Experimental Evaluation Results

## 1. Cryptanalytic Attack Benchmarks (M2 Engine)

| Test Case | Samples | Broken | Success Rate | Avg Execution Time |
| :--- | :---: | :---: | :---: | :---: |
| RSA-512 (Fermat Close Primes) | 15 | 15 | 100.0% | 0.01 ms |
| RSA-1024 (Fermat Close Primes) | 15 | 15 | 100.0% | 0.02 ms |
| RSA-512 (Wiener Low-d) | 15 | 15 | 100.0% | 0.19 ms |
| RSA-1024 (Wiener Low-d) | 15 | 15 | 100.0% | 0.47 ms |
| RSA-1024 (Standard Strong Primes - Control) | 15 | 0 | 0.0% | 117.55 ms |

## 2. Extended Static AST/Lexical Detection Benchmark (M1 — 30-Sample Corpus)

| Metric | Result |
| :--- | :---: |
| Total Samples Evaluated | 30 (15 Vulnerable, 15 Safe) |
| True Positives (TP) / False Negatives (FN) | 10 / 5 |
| True Negatives (TN) / False Positives (FP) | 12 / 3 |
| **Precision** | **76.9%** |
| **Recall** | **66.7%** |
| **F1-Score** | **71.4%** |

### Breakdown by Category
| Sample Category | Samples | Correctly Classified | Accuracy |
| :--- | :---: | :---: | :---: |
| Explicit API | 10 | 10 | 100.0% |
| Aliased/Indirect | 3 | 0 | 0.0% |
| Dynamic/Obfuscated | 2 | 0 | 0.0% |
| Safe Modern/PQC | 12 | 11 | 91.7% |
| Comments/Strings | 3 | 1 | 33.3% |

- **False Positives (3):** s02_ml_dsa_65.py, s12_docstring_md5.py, s13_string_ecc.py
- **False Negatives (5):** v11_alias_hashlib.py, v12_alias_rsa.py, v13_hashlib_new_sha1.py, v14_dynamic_getattr.py, v15_dynamic_import.py

## 3. Scope & Scientific Limitations
- Classical attacks (Fermat, Wiener) execute real arbitrary-precision arithmetic on live generated RSA moduli.
- The 3D Quantum Arena is an educational threat-visualization model estimating logical/physical qubit overhead based on surface-code literature, not a gate-level quantum circuit simulator.