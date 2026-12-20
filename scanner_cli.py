#!/usr/bin/env python3
"""
CryptoRadar Standalone Symbol-Aware AST & SARIF v2.1.0 Quantum-Vulnerability Scanner CLI.
Decoupled from FastAPI so it can run directly in CI/CD pipelines and terminals.
"""
import argparse
import ast
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, List

RULES: Dict[str, Dict[str, str]] = {
    "CR-PQC-001": {
        "name": "QuantumVulnerableRSA",
        "severity": "error",
        "short": "RSA key generation or usage is vulnerable to Shor's quantum algorithm",
        "pqc_fix": "Migrate key exchange to ML-KEM-768 (NIST FIPS 203) and signatures to ML-DSA-65 (NIST FIPS 204).",
    },
    "CR-PQC-002": {
        "name": "QuantumVulnerableECC",
        "severity": "error",
        "short": "Elliptic Curve (ECDSA/ECDH) cryptography is broken by Shor's algorithm",
        "pqc_fix": "Adopt hybrid X25519MLKEM768 for TLS/key-exchange and ML-DSA-65 for digital signatures.",
    },
    "CR-PQC-003": {
        "name": "QuantumVulnerableDH",
        "severity": "error",
        "short": "Finite-field Diffie-Hellman / DSA is vulnerable to quantum period finding",
        "pqc_fix": "Replace classic DH/DSA with ML-KEM-768 / ML-DSA-65.",
    },
    "CR-CLS-004": {
        "name": "BrokenOrWeakHash",
        "severity": "warning",
        "short": "MD5/SHA-1 hash function suffers collision attacks and Grover weakening",
        "pqc_fix": "Upgrade to SHA-256, SHA-384, or SHA3-256 (128-bit post-quantum collision security).",
    },
    "CR-CLS-005": {
        "name": "LegacySymmetricCipher",
        "severity": "warning",
        "short": "DES/3DES/RC4 or short symmetric key provides insufficient quantum resistance",
        "pqc_fix": "Migrate to AES-256-GCM or ChaCha20-Poly1305 (Grover-resistant 256-bit keyspace).",
    },
}

# Used for non-Python config/source files or syntactically invalid Python files (excludes NIST ML-DSA / SLH-DSA)
REGEX_PATTERNS = [
    (re.compile(r"\b(RSA|rsa\.generate_private_key|RSA_WITH_|RS256|RS512|PKCS1v15)\b"), "CR-PQC-001"),
    (re.compile(r"\b(ECDSA|ECDH|secp256r1|secp384r1|prime256v1|ES256|ec\.generate_private_key)\b"), "CR-PQC-002"),
    (re.compile(r"\b(DiffieHellman|DHParameter|(?<!ML-)(?<!SLH-)DSA|dsa\.generate_private_key)\b"), "CR-PQC-003"),
    (re.compile(r"\b(hashlib\.md5|hashlib\.sha1|MD5|SHA1|sha1WithRSAEncryption)\b"), "CR-CLS-004"),
    (re.compile(r"\b(DES|3DES|TripleDES|RC4|ARC4|AES-128)\b"), "CR-CLS-005"),
]

SKIP_FILES = {"scanner_cli.py"}
SKIP_DIRS = {".git", "venv", "tests", ".venv", "__pycache__", "node_modules", ".pytest_cache", "dist", "build"}
SCAN_EXTS = {".py", ".js", ".ts", ".java", ".go", ".c", ".cpp", ".h", ".pem", ".yaml", ".yml", ".json", ".conf"}


class PythonCryptoASTVisitor(ast.NodeVisitor):
    def __init__(self, rel_path: str, lines: List[str]) -> None:
        self.rel_path = rel_path
        self.lines = lines
        self.aliases: Dict[str, str] = {}
        self.findings: List[Dict[str, Any]] = []

    def _add(self, node: ast.AST, rule_id: str, detail: str) -> None:
        line_no = getattr(node, "lineno", 1)
        snippet = self.lines[line_no - 1].strip() if 0 < line_no <= len(self.lines) else ""
        self.findings.append({
            "rule_id": rule_id,
            "file": self.rel_path,
            "line": line_no,
            "engine": "python-ast",
            "detail": detail,
            "snippet": snippet,
            "remediation": RULES[rule_id]["pqc_fix"],
        })

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            local = alias.asname or alias.name
            self.aliases[local] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        for alias in node.names:
            local = alias.asname or alias.name
            self.aliases[local] = f"{mod}.{alias.name}" if mod else alias.name
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        call_name = self._resolve_name(node.func)
        low = call_name.lower()

        if any(k in low for k in ("rsa.generate_private_key", "rsa.generate", "pkcs1_oaep", "pkcs1_15", "pkcs1v15")):
            self._add(node, "CR-PQC-001", f"AST Call '{call_name}' invokes quantum-vulnerable RSA")
        elif any(k in low for k in ("ec.generate_private_key", "ecc.generate", "ecdsa", "ecdh")):
            self._add(node, "CR-PQC-002", f"AST Call '{call_name}' invokes quantum-vulnerable ECC")
        elif any(k in low for k in ("dh.generate_parameters", "dsa.generate_private_key", "dsa.generate")):
            self._add(node, "CR-PQC-003", f"AST Call '{call_name}' invokes quantum-vulnerable DH/DSA")
        elif low in ("hashlib.md5", "hashlib.sha1", "md5.new", "sha1.new") or low.endswith(("hashlib.md5", "hashlib.sha1")):
            self._add(node, "CR-CLS-004", f"AST Call '{call_name}' uses weak hash algorithm")
        elif low == "hashlib.new" or low.endswith(".hashlib.new"):
            alg_node = node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "name"), None)
            if isinstance(alg_node, ast.Constant) and isinstance(alg_node.value, str):
                if alg_node.value.lower().replace("-", "") in {"md5", "sha1"}:
                    self._add(node, "CR-CLS-004", f"AST Call '{call_name}(\"{alg_node.value}\")' uses weak hash algorithm")
        elif any(k in low for k in ("des.new", "des3.new", "arc4.new")):
            self._add(node, "CR-CLS-005", f"AST Call '{call_name}' uses legacy symmetric cipher")
        self.generic_visit(node)

    def _resolve_name(self, func: ast.AST) -> str:
        raw = self._extract_dotted(func)
        if not raw:
            return ""
        parts = raw.split(".")
        if parts[0] in self.aliases:
            parts[0] = self.aliases[parts[0]]
        return ".".join(parts)

    @staticmethod
    def _extract_dotted(func: ast.AST) -> str:
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute):
            prefix = PythonCryptoASTVisitor._extract_dotted(func.value)
            return f"{prefix}.{func.attr}" if prefix else func.attr
        return ""


from fnmatch import fnmatch
from m1_discover.ast_engine import SemanticCryptoASTVisitor

REPORT_ARTIFACT_PATTERNS = (
    "benchmark_*.json",
    "*_report.json",
    "*_output.json",
    "benchmark_*.py",
    "*.sarif",
    "cbom*.json",
    "package-lock.json",
    "benchmark_vs_bandit.py",
)

_CWE_TO_CLI_RULE = {
    "CWE-326": "CR-PQC-001",
    "CWE-328": "CR-CLS-004",
    "CWE-327": "CR-CLS-005",
}

_EXTRA_SKIP_DIRS = {"reports", "outputs", "docs"}


def _is_skipped_artifact(fname: str) -> bool:
    return fname in SKIP_FILES or any(fnmatch(fname, pat) for pat in REPORT_ARTIFACT_PATTERNS)


def scan_repository(target_dir: Path) -> List[Dict[str, Any]]:
    target_path = Path(target_dir)
    all_findings: List[Dict[str, Any]] = []
    seen = set()

    def _emit(item: Dict[str, Any]) -> None:
        key = (item["file"], item["line"], item["rule_id"])
        if key not in seen:
            seen.add(key)
            all_findings.append(item)

    if target_path.is_file():
        file_iter = [(target_path.parent, [target_path.name])]
        base_root = target_path.parent
    else:
        file_iter = []
        base_root = target_path
        skip_dirs_all = SKIP_DIRS | _EXTRA_SKIP_DIRS
        for root, dirs, files in os.walk(target_path):
            dirs[:] = [d for d in sorted(dirs) if d not in skip_dirs_all]
            file_iter.append((Path(root), sorted(files)))

    for root_path, files in file_iter:
        for fname in files:
            if _is_skipped_artifact(fname):
                continue
            fpath = root_path / fname
            if fpath.suffix.lower() not in SCAN_EXTS:
                continue
            try:
                content = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel_path = str(fpath.relative_to(base_root)) if fpath.is_relative_to(base_root) else fname
            lines = content.splitlines()

            if fpath.suffix.lower() == ".py":
                try:
                    parsed = ast.parse(content)
                except SyntaxError:
                    for idx, line in enumerate(lines, 1):
                        stripped = line.strip()
                        if not stripped or stripped.startswith("#"):
                            continue
                        for pattern, rule_id in REGEX_PATTERNS:
                            m = pattern.search(line)
                            if m:
                                _emit({
                                    "rule_id": rule_id,
                                    "file": rel_path,
                                    "line": idx,
                                    "engine": "lexical-pattern",
                                    "detail": f"Detected '{m.group(0)}' ({RULES[rule_id]['short']})",
                                    "snippet": stripped,
                                    "remediation": RULES[rule_id]["pqc_fix"],
                                })
                    continue

                # Pass 1: PQC-focused AST visitor
                pqc_visitor = PythonCryptoASTVisitor(rel_path, lines)
                pqc_visitor.visit(parsed)
                for item in pqc_visitor.findings:
                    _emit(item)

                # Pass 2: Unified M1 SemanticCryptoASTVisitor (bounded constant folding + dynamic lookups)
                sem_visitor = SemanticCryptoASTVisitor(rel_path)
                sem_visitor.visit(parsed)
                for finding in sem_visitor.findings:
                    rule_id = _CWE_TO_CLI_RULE.get(finding.get("cwe", ""))
                    if not rule_id:
                        continue
                    line_no = int(finding.get("line", 1))
                    snippet = lines[line_no - 1].strip() if 0 < line_no <= len(lines) else ""
                    _emit({
                        "rule_id": rule_id,
                        "file": rel_path,
                        "line": line_no,
                        "engine": "python-ast-unified",
                        "detail": finding.get("description", RULES[rule_id]["short"]),
                        "snippet": snippet,
                        "remediation": RULES[rule_id]["pqc_fix"],
                    })
            else:
                for idx, line in enumerate(lines, 1):
                    stripped = line.strip()
                    if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                        continue
                    for pattern, rule_id in REGEX_PATTERNS:
                        m = pattern.search(line)
                        if m:
                            _emit({
                                "rule_id": rule_id,
                                "file": rel_path,
                                "line": idx,
                                "engine": "lexical-pattern",
                                "detail": f"Detected '{m.group(0)}' ({RULES[rule_id]['short']})",
                                "snippet": stripped,
                                "remediation": RULES[rule_id]["pqc_fix"],
                            })

    return all_findings




def to_sarif(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    rules_list = [
        {
            "id": rid,
            "name": meta["name"],
            "shortDescription": {"text": meta["short"]},
            "help": {"text": meta["pqc_fix"]},
            "defaultConfiguration": {"level": meta["severity"]},
        }
        for rid, meta in RULES.items()
    ]
    results = [
        {
            "ruleId": f["rule_id"],
            "level": RULES[f["rule_id"]]["severity"],
            "message": {"text": f"{f['detail']} | Remediation: {f['remediation']}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f["file"]},
                        "region": {"startLine": f["line"]},
                    }
                }
            ],
        }
        for f in findings
    ]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CryptoRadar-PQC-Scanner",
                        "version": "2.2.0",
                        "informationUri": "https://github.com/CryptoRadar",
                        "rules": rules_list,
                    }
                },
                "results": results,
            }
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="CryptoRadar Quantum-Readiness AST & SARIF Scanner")
    parser.add_argument("target", nargs="?", default=".", help="Directory to scan (default: current directory)")
    parser.add_argument("--sarif", type=str, default="", help="Write SARIF v2.1.0 report to file path")
    parser.add_argument("--fail-on-error", action="store_true", help="Exit with code 1 if PQC errors are found")
    args = parser.parse_args()

    target_path = Path(args.target).resolve()
    findings = scan_repository(target_path)

    print(f"[CryptoRadar CLI] Scanned: {target_path}")
    print(f"[CryptoRadar CLI] Total quantum/cryptographic findings: {len(findings)}")
    for f in findings[:25]:
        print(f"  - [{f['rule_id']}] {f['file']}:{f['line']} ({f['engine']}) -> {f['detail']}")

    if args.sarif:
        sarif_path = Path(args.sarif)
        sarif_path.parent.mkdir(parents=True, exist_ok=True)
        sarif_path.write_text(json.dumps(to_sarif(findings), indent=2), encoding="utf-8")
        print(f"[CryptoRadar CLI] SARIF v2.1.0 report saved to: {sarif_path}")

    if args.fail_on_error and any(RULES[f["rule_id"]]["severity"] == "error" for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
