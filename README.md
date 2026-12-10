# CryptoRadar — Quantum-Readiness Auditing & PQC Migration Platform

CryptoRadar is a cryptographic auditing and Post-Quantum Cryptography (PQC) migration platform structured across six modular stages (**M1 -> M6**) alongside a standalone **AST & SARIF v2.1.0 CLI scanner** and an interactive **3D Quantum Threat Visualization Arena**.

## Architecture Overview

| Module | Component | Core Function |
| :--- | :--- | :--- |
| **M1** | Static Crypto Discovery (`scanner_cli.py`) | Python AST & lexical scanner detecting quantum-vulnerable primitives (`RSA`, `ECC`, `DH/DSA`) and weak hashes (`MD5`, `SHA-1`), exporting **SARIF v2.1.0** reports. |
| **M2** | Classical Cryptanalysis Engine | Real arbitrary-precision implementations of **Fermat Close-Prime Factorization** and **Wiener Continued-Fraction Attack** on live RSA moduli. |
| **M3** | Quantum Risk Prioritization | Evaluates Harvest-Now-Decrypt-Later (HNDL) urgency using **Mosca Theorem** (`X + Y > Z`). |
| **M4** | PQC Remediation Engine | Migrates vulnerable asymmetric workflows to NIST standards: **ML-KEM-768 (FIPS 203)** and **ML-DSA-65 (FIPS 204)** via `liboqs`. |
| **M5** | Cryptographic Inventory & Telemetry | Aggregates findings, key fingerprints, and remediation status across endpoints. |
| **M6** | Web Dashboard & 3D Threat Arena (`m6_ui/`) | FastAPI web interface + local `Three.js` 3D enterprise visualization (`Red Team` vs `Blue Team PQC`). |

## Quick Start

1. Activate environment: `source venv/bin/activate`
2. Run standalone AST & SARIF scan: `python scanner_cli.py . --sarif reports/cryptoradar.sarif`
3. Run automated tests: `pytest -v`
4. Run experimental benchmarks: `python benchmark_eval.py`
5. Launch web server: `python -m m6_ui.app` (Main UI: `http://localhost:8000/`, 3D Arena: `http://localhost:8000/v2/quantum-arena`)

## Scientific Scope & Limitations

1. **Real Classical Cryptanalysis (M2):** Fermat and Wiener attacks execute genuine mathematical factorization and continued-fraction recovery on freshly generated RSA moduli.
2. **Educational 3D Quantum Visualization (M6):** The 3D Quantum Arena models Shor algorithm threat scenarios and estimates logical/physical surface-code qubit requirements based on literature formulas. It is an **educational threat-visualization model**, not a gate-level quantum circuit simulator.
3. **Detection Bounds (M1):** Static AST and regex scanning achieves high recall on explicit cryptographic API calls, while obfuscated or dynamically loaded primitives remain outside static analysis scope.
