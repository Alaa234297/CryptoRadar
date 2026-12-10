# CryptoRadar Experimental Evaluation Results

## 1. Cryptanalytic Attack Benchmarks (M2 Engine)

| Test Case | Samples | Broken | Success Rate | Avg Execution Time |
| :--- | :---: | :---: | :---: | :---: |
| RSA-512 (Fermat Close Primes) | 15 | 15 | 100.0% | 0.01 ms |
| RSA-1024 (Fermat Close Primes) | 15 | 15 | 100.0% | 0.02 ms |
| RSA-512 (Wiener Low-d) | 15 | 15 | 100.0% | 0.25 ms |
| RSA-1024 (Wiener Low-d) | 15 | 15 | 100.0% | 0.56 ms |
| RSA-1024 (Standard Strong Primes - Control) | 15 | 0 | 0.0% | 153.83 ms |

## 2. Extended Static AST/Lexical Detection Benchmark (M1 — 30-Sample Corpus)

| Metric | Result |
| :--- | :---: |
| Total Samples Evaluated | 30 (15 Vulnerable, 15 Safe) |
| True Positives (TP) / False Negatives (FN) | 13 / 2 |
| True Negatives (TN) / False Positives (FP) | 15 / 0 |
| **Precision** | **100.0%** |
| **Recall** | **86.7%** |
| **F1-Score** | **92.9%** |

### Breakdown by Category
| Sample Category | Samples | Correctly Classified | Accuracy |
| :--- | :---: | :---: | :---: |
| Explicit API | 10 | 10 | 100.0% |
| Aliased/Indirect | 3 | 3 | 100.0% |
| Dynamic/Obfuscated | 2 | 0 | 0.0% |
| Safe Modern/PQC | 12 | 12 | 100.0% |
| Comments/Strings | 3 | 3 | 100.0% |

- **False Positives (0):** None
- **False Negatives (2):** v14_dynamic_getattr.py, v15_dynamic_import.py

## 3. Scope & Scientific Limitations
- Classical attacks (Fermat, Wiener) execute real arbitrary-precision arithmetic on live generated RSA moduli.
- The 3D Quantum Arena is an educational threat-visualization model estimating logical/physical qubit overhead based on surface-code literature, not a gate-level quantum circuit simulator## 2. Extended Static AST/Lexical Detection Benchmark (M1 — 30-Sample Corpus)

| Metric | Result |
| :--- | :---: |
| Total Samples Evaluated | 30 (15 Vulnerable, 15 Safe) |
| True Positives (TP) / False Negatives (FN) | 13 / 2 |
| True Negatives (TN) / False Positives (FP) | 15 / 0 |
| **Precision** | **100.0%** |
| **Recall** | **86.7%** |
| **F1-Score** | **92.9%** |

### Breakdown by Category
| Sample Category | Samples | Correctly Classified | Accuracy |
| :--- | :---: | :---: | :---: |
| Explicit API | 10 | 10 | 100.0% |
| Aliased/Indirect | 3 | 3 | 100.0% |
| Dynamic/Obfuscated | 2 | 0 | 0.0% |
| Safe Modern/PQC | 12 | 12 | 100.0% |
| Comments/Strings | 3 | 3 | 100.0% |

- **False Positives (0):** None
- **False Negatives (2):** v14_dynamic_getattr.py, v15_dynamic_import.py

## 3. Scope & Scientific Limitations
- Classical attacks (Fermat, Wiener) execute real arbitrary-precision arithmetic on live generated RSA moduli.
- The 3D Quantum Arena is an educational threat-visualization model estimating logical/physical qubit overhead based on surface-code literature, not a gate-level quantum circuit simulator.
