# CryptoRadar Experimental Evaluation Results

## 1. Cryptanalytic Attack Benchmarks (M2 Engine)

| Test Case | Samples | Broken | Success Rate | Avg Execution Time |
| :--- | :---: | :---: | :---: | :---: |
| RSA-512 (Fermat Close Primes) | 15 | 15 | 100.0% | 0.01 ms |
| RSA-1024 (Fermat Close Primes) | 15 | 15 | 100.0% | 0.02 ms |
| RSA-512 (Wiener Low-d) | 15 | 15 | 100.0% | 0.24 ms |
| RSA-1024 (Wiener Low-d) | 15 | 15 | 100.0% | 0.57 ms |
| RSA-1024 (Standard Strong Primes - Control) | 15 | 0 | 0.0% | 134.37 ms |

## 2. Static AST/Lexical Detection Accuracy (M1 Engine)

- **True Positives (TP):** 3 / 3
- **False Positives (FP):** 0 / 2
- **False Negatives (FN):** 0 / 3
- **Precision:** 100.0% | **Recall:** 100.0%

## 3. Scope & Scientific Limitations
- Classical attacks (Fermat, Wiener) execute real arbitrary-precision arithmetic on live generated RSA moduli.
- The 3D Quantum Arena is an educational threat-visualization model estimating logical/physical qubit overhead based on surface-code literature, not a gate-level quantum circuit simulator.