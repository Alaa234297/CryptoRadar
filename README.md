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

## Empirical Benchmark: M1 AST Engine vs. Bandit

CryptoRadar's extended M1 visitor (`m6_ui/v2_extensions.py:SemanticCryptoASTVisitor`) was evaluated against **Bandit** (crypto/TLS rules: `B303`, `B304`, `B305`, `B311`, `B323`, `B324`, `B413`, `B501`–`B505`, `B508`, `B509`) via `benchmark_vs_bandit.py`.

### 1. Targeted Edge-Case Upgrade (Before vs. After, 5 Probes)

Adding `visit_Import` / `visit_ImportFrom` symbol-table resolution and bounded constant folding (depth <= 8) fixed a missed alias case and caught static-concatenation dynamic lookups:

| Engine | TP | FP | FN | TN | Precision | Recall | F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| CryptoRadar M1 (Before) | 1 | 0 | 2 | 2 | 100.0% | 33.3% | 50.0% |
| Bandit (Crypto Rules) | 2 | 0 | 1 | 2 | 100.0% | 66.7% | 80.0% |
| CryptoRadar M1 (After) | 3 | 0 | 0 | 2 | 100.0% | 100.0% | 100.0% |

### 2. Balanced 14-Probe Suite (7 Clean Controls + 7 Vulnerable Cases)

| Engine | TP | FP | FN | TN | Precision | Recall | F1 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| CryptoRadar M1 (Extended) | 7 | 0 | 0 | 7 | 100.0% | 100.0% | 100.0% |
| Bandit (Crypto Rules) | 3 | 0 | 4 | 7 | 100.0% | 42.9% | 60.0% |

- **Repository `samples/` Corpus (4 files):** Exact parity (`more_crypto.py`: 1/`B303`, `vulnerable_app.py`: 1/`B505`, secured counterparts: 0).
- **Divergence:** Both tools agreed on direct calls, aliased imports, RSA key sizes, NIST PQC identifiers (`ML-DSA-65`, `ML-KEM-768`), and comments. The 4 Bandit misses involved static string concatenation / dynamic loading (`getattr`, multi-line concat, `importlib.import_module`, and `hashlib.new`).
- **Artifacts:** `benchmark_bandit_BEFORE.json`, `benchmark_bandit_report.json`.

### 3. Threats to Validity & Architectural Notes

- **Selection bias:** The 14-probe suite targets specific obfuscation patterns alongside clean controls; it demonstrates capability differences, not universal superiority across arbitrary codebases.
- **Theoretical limit (Rice's Theorem):** Runtime-determined names (`getattr(hashlib, sys.argv[1])`, `L1_runtime_argv_limit`) are excluded from F1; both tools report `CLEAN`.
- **Timing caveat:** Bandit timings include CLI subprocess startup overhead while M1 runs in-process.
- **Scanner & CI architecture:** Both scanners run in a single unified GitHub Actions pipeline (`.github/workflows/cryptoradar-ci.yml`, Python 3.12) with distinct SARIF categories (`cryptoradar-cli` and `cryptoradar-m1-v2`) and no `continue-on-error`. `scanner_cli.py` remains decoupled from FastAPI for lightweight CLI runs, while `sarif_exporter.py` and the Web UI invoke `m6_ui/v2_extensions.py`. The AST pre-commit hook is version-controlled in `.githooks/pre-commit` (enable via `bash scripts/install_hooks.sh`).
- **3D Quantum Cyber Range Disclaimer:** `/v2/quantum-arena` is a conceptual educational visualization. Empirical cryptographic results reside in M1 (AST auditing) and M2 (Fermat/Wiener/shared-prime solvers with negative control validation).

### 4. Reproducibility

```bash
pytest -v
python benchmark_vs_bandit.py
python cli.py serve
```
