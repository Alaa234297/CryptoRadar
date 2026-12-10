import argparse
import ast
import difflib
import re
import shutil
from pathlib import Path

PQC_HEADER = "import oqs  # NIST Post-Quantum Cryptography (FIPS 203 / FIPS 204)\n"

RULES = [
    (
        re.compile(r"rsa\.generate_private_key\((?:[^()]*|\([^()]*\))*\)"),
        'oqs.KeyEncapsulation("ML-KEM-768")  # NIST FIPS 203 Key Encapsulation',
        True,
    ),
    (
        re.compile(r"ec\.generate_private_key\((?:[^()]*|\([^()]*\))*\)"),
        'oqs.Signature("ML-DSA-65")  # NIST FIPS 204 Digital Signature',
        True,
    ),
    (
        re.compile(r"hashlib\.(md5|sha1)\("),
        "hashlib.sha256(",
        False,
    ),
]

LEGACY_IMPORT_RE = re.compile(
    r"^from\s+cryptography\.hazmat\.primitives\.asymmetric\s+import\s+(?:rsa|ec)(?:\s*,\s*(?:rsa|ec))*\s*\n?",
    re.MULTILINE,
)


def analyze_downstream_calls(source: str) -> list[dict]:
    """AST Def-Use analysis: detect downstream methods on migrated key objects that require liboqs API refactoring."""
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    tracked_vars: dict[str, str] = {}
    warnings: list[dict] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Assign) and isinstance(node.value, ast.Call):
            func = node.value.func
            if isinstance(func, ast.Attribute) and func.attr == "generate_private_key":
                if isinstance(func.value, ast.Name) and func.value.id in {"rsa", "ec"}:
                    target_api = "ML-KEM-768 (encap_secret/decap_secret)" if func.value.id == "rsa" else "ML-DSA-65 (sign/verify)"
                    for t in node.targets:
                        if isinstance(t, ast.Name):
                            tracked_vars[t.id] = target_api

    if not tracked_vars:
        return []

    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name) and node.func.value.id in tracked_vars:
                var_name = node.func.value.id
                warnings.append({
                    "line": node.lineno,
                    "variable": var_name,
                    "method": node.func.attr,
                    "target_pqc": tracked_vars[var_name],
                    "message": f"Line {node.lineno}: '{var_name}.{node.func.attr}()' requires manual semantic refactoring to {tracked_vars[var_name]}.",
                })
    return sorted(warnings, key=lambda w: w["line"])


def remediate_source(source: str) -> tuple[str, int]:
    """Transform quantum-vulnerable boilerplate calls into NIST PQC equivalents."""
    updated = source
    changes = 0
    needs_oqs = False

    for pattern, replacement, require_oqs in RULES:
        updated, count = pattern.subn(replacement, updated)
        if count > 0:
            changes += count
            if require_oqs:
                needs_oqs = True

    if needs_oqs:
        updated = LEGACY_IMPORT_RE.sub("", updated)
        if "import oqs" not in updated:
            updated = PQC_HEADER + updated

    return updated, changes


def remediate_file(file_path: Path, apply: bool = False) -> dict:
    original = file_path.read_text(encoding="utf-8")
    semantic_warnings = analyze_downstream_calls(original)
    patched, changes = remediate_source(original)
    diff = "".join(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            patched.splitlines(keepends=True),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
        )
    )
    if apply and changes > 0:
        shutil.copy2(file_path, file_path.with_suffix(file_path.suffix + ".bak"))
        file_path.write_text(patched, encoding="utf-8")
    return {
        "file": str(file_path),
        "changes": changes,
        "applied": apply and changes > 0,
        "diff": diff,
        "semantic_warnings": semantic_warnings,
    }


def main():
    parser = argparse.ArgumentParser(description="CryptoRadar AST-Assisted PQC Code Patcher")
    parser.add_argument("target", help="Python file or directory to remediate")
    parser.add_argument("--apply", action="store_true", help="Write changes to disk (creates .bak backup)")
    args = parser.parse_args()

    target = Path(args.target)
    files = [target] if target.is_file() else sorted(target.rglob("*.py"))
    total_changes = 0

    for f in files:
        if ".venv" in f.parts or "venv" in f.parts or f.name.startswith("test_"):
            continue
        res = remediate_file(f, apply=args.apply)
        if res["changes"] > 0:
            total_changes += res["changes"]
            print(f"[+] {res['file']}: {res['changes']} vulnerability(ies) remediated (applied={res['applied']})")
            print(res["diff"])
            for w in res["semantic_warnings"]:
                print(f"    [!] Semantic Refactor Needed -> {w['message']}")

    if total_changes == 0:
        print("[✓] No quantum-vulnerable patterns required patching.")


if __name__ == "__main__":
    main()
