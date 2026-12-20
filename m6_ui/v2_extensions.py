import ast
import json
import math
import re
import sqlite3
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, JSONResponse

router = APIRouter(prefix="/v2", tags=["CryptoRadar v2 Extensions"])

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)
DB_PATH = DATA_DIR / "scan_history.db"


# ==========================================
# 1. قاعدة بيانات سجل الفحوصات (SQLite)
# ==========================================
def init_history_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            filename TEXT NOT NULL,
            score INTEGER NOT NULL,
            critical_count INTEGER NOT NULL,
            high_count INTEGER NOT NULL,
            total_findings INTEGER NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def record_scan(filename: str, score: int, findings: List[Dict[str, Any]]) -> None:
    init_history_db()
    crit = sum(1 for f in findings if f["severity"] == "CRITICAL")
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT INTO scan_history (timestamp, filename, score, critical_count, high_count, total_findings) VALUES (?, ?, ?, ?, ?, ?)",
        (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), filename, score, crit, high, len(findings)),
    )
    conn.commit()
    conn.close()


init_history_db()


# ==========================================
# 2. محرك التحليل الدلالي (AST + CBOM + SARIF)
# ==========================================
class SemanticCryptoASTVisitor(ast.NodeVisitor):
    def __init__(self, source_code: str, filename: str = "sample.py"):
        self.lines = source_code.splitlines()
        self.filename = filename
        self.findings: List[Dict[str, Any]] = []
        self.cbom_assets: List[Dict[str, Any]] = []
        self.constant_vars: Dict[str, Any] = {}
        self.aliases: Dict[str, str] = {}

    def _add(self, line: int, severity: str, rule_id: str, algorithm: str, cwe: str, issue: str, fix_code: str):
        snippet = self.lines[line - 1].strip() if 0 < line <= len(self.lines) else ""
        self.findings.append({
            "file": self.filename,
            "line": line,
            "severity": severity,
            "rule_id": rule_id,
            "algorithm": algorithm,
            "cwe": cwe,
            "issue": issue,
            "snippet": snippet,
            "fix_code": fix_code,
        })
        self.cbom_assets.append({
            "type": "cryptographic-asset",
            "name": algorithm,
            "version": "deprecated" if severity in ("CRITICAL", "HIGH") else "review",
            "properties": [
                {"name": "location", "value": f"{self.filename}:{line}"},
                {"name": "cwe", "value": cwe},
            ],
        })

    def _eval_str(self, node: ast.AST, _depth: int = 0) -> str | None:
        """Bounded constant folding + variable propagation for strings (depth <= 8)."""
        if _depth > 8:
            return None
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name) and node.id in self.constant_vars:
            val = self.constant_vars[node.id]
            return val if isinstance(val, str) else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            left = self._eval_str(node.left, _depth + 1)
            right = self._eval_str(node.right, _depth + 1)
            if left is not None and right is not None:
                return left + right
        if isinstance(node, ast.JoinedStr):
            parts = []
            for part in node.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    parts.append(part.value)
                elif isinstance(part, ast.FormattedValue):
                    sub = self._eval_str(part.value, _depth + 1)
                    if sub is None:
                        return None
                    parts.append(sub)
                else:
                    return None
            return "".join(parts)
        return None

    def _resolve_dynamic_ref(self, node: ast.AST) -> str | None:
        """Resolves getattr(mod, expr) and importlib.import_module(expr)."""
        if not isinstance(node, ast.Call):
            return None
        callee = self._full_name(node.func)
        if callee == "getattr" and len(node.args) >= 2:
            base = self._full_name(node.args[0])
            attr = self._eval_str(node.args[1])
            if base and attr:
                return f"{base}.{attr}"
        if callee in ("importlib.import_module", "import_module", "__import__") and node.args:
            mod = self._eval_str(node.args[0])
            if mod:
                return mod
        return None

    def _full_name(self, node: ast.AST) -> str:
        dyn = self._resolve_dynamic_ref(node)
        if dyn:
            return dyn
        if isinstance(node, ast.Name):
            return self.aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            parent = self._full_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""

    def visit_Import(self, node: ast.Import):
        for alias in node.names:
            key = alias.asname or alias.name
            self.aliases[key] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom):
        for alias in node.names:
            key = alias.asname or alias.name
            self.aliases[key] = f"{node.module}.{alias.name}" if node.module else alias.name
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign):
        sensitive_names = ("secret", "private_key", "api_key", "password", "passwd", "jwt_secret", "aes_key", "token")
        eval_s = self._eval_str(node.value)
        dyn_ref = self._resolve_dynamic_ref(node.value)
        known_prefixes = ("hashlib.", "Crypto.", "Cryptodome.", "cryptography.", "random.")
        attr_ref = None
        if dyn_ref is None and isinstance(node.value, (ast.Name, ast.Attribute)):
            candidate = self._full_name(node.value)
            if candidate.startswith(known_prefixes):
                attr_ref = candidate

        for target in node.targets:
            if isinstance(target, ast.Name):
                t_lower = target.id.lower()
                # تتبع الثوابت النصية والبايتية (بما يشمل دمج السلاسل النصية البسيط)
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, bytes):
                    self.constant_vars[target.id] = node.value.value
                elif eval_s is not None:
                    self.constant_vars[target.id] = eval_s
                else:
                    self.constant_vars.pop(target.id, None)

                # تتبع الأسماء المستعارة للدوال/الوحدات المحمّلة ديناميكياً
                resolved_target = dyn_ref or attr_ref
                if resolved_target:
                    self.aliases[target.id] = resolved_target
                else:
                    self.aliases.pop(target.id, None)

                # أ. كشف المفاتيح السرية المكتوبة مباشرة في الكود (Hardcoded Secrets)
                if isinstance(node.value, ast.Constant) and isinstance(node.value.value, (str, bytes)):
                    if any(s in t_lower for s in sensitive_names) and len(node.value.value) >= 6:
                        self._add(
                            node.lineno, "CRITICAL", "CR-SEC-001", "Hardcoded Secret", "CWE-798",
                            f"تضمين قيمة سرية مباشرة داخل المتغير '{target.id}' في الكود المصدري.",
                            f"import os\n{target.id} = os.environ.get('{target.id.upper()}')"
                        )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        fn = self._full_name(node.func)
        fn_lower = fn.lower()

        # ب. كشف دوال الهاش المكسورة (MD5 / SHA-1) بما يشمل الأسماء المستعارة وgetattr وhashlib.new
        if fn_lower.endswith(".md5") or fn_lower == "md5" or "md5.new" in fn_lower:
            self._add(
                node.lineno, "HIGH", "CR-HASH-001", "MD5", "CWE-328",
                "استخدام خوارزمية MD5 المكسورة والمعرضة لهجمات التصادم (Collision Attacks).",
                "import hashlib\ndigest = hashlib.sha256(data).hexdigest()  # أو argon2 لكلمات المرور"
            )
        elif fn_lower.endswith(".sha1") or fn_lower == "sha1" or "sha1.new" in fn_lower:
            self._add(
                node.lineno, "HIGH", "CR-HASH-002", "SHA-1", "CWE-328",
                "استخدام خوارزمية SHA-1 الضعيفة (معرضة لهجمات التصادم).",
                "import hashlib\ndigest = hashlib.sha3_256(data).hexdigest()"
            )
        elif fn_lower == "hashlib.new" and node.args:
            alg = self._eval_str(node.args[0])
            if alg and alg.lower() == "md5":
                self._add(
                    node.lineno, "HIGH", "CR-HASH-001", "MD5", "CWE-328",
                    "استدعاء خوارزمية MD5 المكسورة عبر hashlib.new.",
                    "import hashlib\ndigest = hashlib.sha256(data).hexdigest()"
                )
            elif alg and alg.lower() in ("sha1", "sha-1"):
                self._add(
                    node.lineno, "HIGH", "CR-HASH-002", "SHA-1", "CWE-328",
                    "استدعاء خوارزمية SHA-1 الضعيفة عبر hashlib.new.",
                    "import hashlib\ndigest = hashlib.sha3_256(data).hexdigest()"
                )

        # ج. كشف مفاتيح RSA الضعيفة (< 2048 بت)
        if "generate" in fn_lower:
            bits = None
            for kw in node.keywords:
                if kw.arg in ("key_size", "bits") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, int):
                    bits = kw.value.value
            if bits is None and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, int):
                if node.args[0].value in (256, 512, 768, 1024, 1536, 2048, 3072, 4096):
                    bits = node.args[0].value
            if bits is not None and bits < 2048:
                self._add(
                    node.lineno, "CRITICAL", "CR-RSA-001", f"RSA-{bits}", "CWE-326",
                    f"طول مفتاح RSA ({bits} بت) غير كافٍ وقابل للتحليل الرياضي.",
                    "from Crypto.PublicKey import RSA\nkey = RSA.generate(3072)  # أو الترقية إلى ML-KEM / Ed25519"
                )

        # د. كشف التشفير المتماثل الضعيف ووضع ECB
        if any(bad in fn.upper() for bad in ("DES.NEW", "ARC4.NEW", "RC4", "BLOWFISH.NEW")):
            self._add(
                node.lineno, "CRITICAL", "CR-SYM-001", fn, "CWE-327",
                f"استخدام خوارزمية تشفير قديمة وغير آمنة ({fn}).",
                "from Crypto.Cipher import AES\ncipher = AES.new(key_32_bytes, AES.MODE_GCM)"
            )

        for arg in node.args:
            if "MODE_ECB" in self._full_name(arg) or "ECB" in self._full_name(arg):
                self._add(
                    node.lineno, "HIGH", "CR-SYM-002", "AES-ECB", "CWE-327",
                    "وضع ECB يشفر الكتل المتطابقة بنفس الناتج ويكشف الأنماط (No Semantic Security).",
                    "cipher = AES.new(key, AES.MODE_GCM)\nciphertext, tag = cipher.encrypt_and_digest(plaintext)"
                )

        # هـ. كشف تمرير Nonce أو IV ثابت (Static / Reused Nonce - CWE-329)
        for kw in node.keywords:
            if kw.arg in ("nonce", "iv"):
                is_static = False
                if isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, (bytes, str)):
                    is_static = True
                elif isinstance(kw.value, ast.Name) and kw.value.id in self.constant_vars:
                    is_static = True
                if is_static:
                    self._add(
                        node.lineno, "CRITICAL", "CR-NONCE-001", f"Static {kw.arg.upper()}", "CWE-329",
                        f"استخدام قيمة ثابتة لمعامل '{kw.arg}' يؤدي إلى كسر سرية التشفير عند إعادة الاستخدام.",
                        f"import os\n{kw.arg} = os.urandom(12)  # توليد عشوائي فريد لكل عملية تشفير"
                    )

        # و. كشف التوليد العشوائي غير الآمن (random بدل secrets)
        if fn_lower.startswith("random."):
            self._add(
                node.lineno, "MEDIUM", "CR-RNG-001", fn, "CWE-338",
                "وحدة random القياسية حتمية ولا تصلح لتوليد المفاتيح أو الرموز الأمنية.",
                "import secrets\ntoken = secrets.token_urlsafe(32)"
            )

        self.generic_visit(node)


def _build_reports(target_name: str, findings: List[Dict[str, Any]], cbom_assets: List[Dict[str, Any]], save: bool = True) -> Dict[str, Any]:
    penalty = sum(25 if f["severity"] == "CRITICAL" else (15 if f["severity"] == "HIGH" else 8) for f in findings)
    score = max(0, 100 - penalty)

    cbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"vendor": "CryptoRadar", "name": "CryptoRadar AST Engine", "version": "2.0"}],
            "component": {"name": target_name, "type": "application"},
        },
        "components": cbom_assets,
    }

    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "CryptoRadar",
                    "version": "2.0.0",
                    "informationUri": "https://github.com/cryptoradar",
                }
            },
            "results": [
                {
                    "ruleId": f["rule_id"],
                    "level": "error" if f["severity"] in ("CRITICAL", "HIGH") else "warning",
                    "message": {"text": f"[{f['cwe']}] {f['issue']}"},
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {"uri": f["file"]},
                            "region": {"startLine": f["line"]},
                        }
                    }],
                }
                for f in findings
            ],
        }],
    }

    if save:
        record_scan(target_name, score, findings)

    return {
        "filename": target_name,
        "score": score,
        "findings": findings,
        "cbom": cbom,
        "sarif": sarif,
    }


def analyze_source_ast(source_code: str, filename: str = "code.py", save: bool = True) -> Dict[str, Any]:
    try:
        tree = ast.parse(source_code)
    except SyntaxError as exc:
        return {"error": f"خطأ في بنية كود بايثون بالسطر {exc.lineno}: {exc.msg}"}

    visitor = SemanticCryptoASTVisitor(source_code, filename)
    visitor.visit(tree)
    return _build_reports(filename, visitor.findings, visitor.cbom_assets, save=save)


# ==========================================
# 3. محرك فحص مستودعات GitHub مباشرة
# ==========================================
def scan_github_repo(repo_url: str, max_files: int = 25) -> Dict[str, Any]:
    match = re.search(r"github\.com/([^/]+)/([^/#?]+)", repo_url.strip())
    if not match:
        return {"error": "رابط GitHub غير صالح. الصيغة المطلوبة: https://github.com/owner/repo"}

    owner = match.group(1)
    repo = match.group(2).removesuffix(".git")
    tree_api = f"https://api.github.com/repos/{owner}/{repo}/git/trees/HEAD?recursive=1"

    req = urllib.request.Request(tree_api, headers={"User-Agent": "CryptoRadar-v2-Auditor"})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            tree_data = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        return {"error": f"تعذر الوصول إلى المستودع (HTTP {e.code}). تأكد أن المستودع عام (Public) وصحيح."}
    except Exception as e:
        return {"error": f"فشل الاتصال بـ GitHub: {e}"}

    py_paths = [
        item["path"]
        for item in tree_data.get("tree", [])
        if item.get("type") == "blob"
        and item.get("path", "").endswith(".py")
        and not any(skip in item["path"].split("/") for skip in ("venv", ".venv", "node_modules", "__pycache__"))
    ][:max_files]

    if not py_paths:
        return {"error": "لم يتم العثور على ملفات بايثون (.py) في هذا المستودع."}

    all_findings: List[Dict[str, Any]] = []
    all_assets: List[Dict[str, Any]] = []

    for path in py_paths:
        raw_url = f"https://raw.githubusercontent.com/{owner}/{repo}/HEAD/{path}"
        try:
            raw_req = urllib.request.Request(raw_url, headers={"User-Agent": "CryptoRadar-v2-Auditor"})
            with urllib.request.urlopen(raw_req, timeout=10) as raw_resp:
                code_text = raw_resp.read().decode("utf-8", errors="ignore")
            tree = ast.parse(code_text)
            visitor = SemanticCryptoASTVisitor(code_text, filename=path)
            visitor.visit(tree)
            all_findings.extend(visitor.findings)
            all_assets.extend(visitor.cbom_assets)
        except Exception:
            continue

    report = _build_reports(f"github:{owner}/{repo}", all_findings, all_assets, save=True)
    report["scanned_files_count"] = len(py_paths)
    return report


# ==========================================
# 4. وحدة تدقيق متانة مفاتيح RSA (Key Hygiene)
# ==========================================
def check_fermat_proximity(n: int, max_steps: int = 100000) -> Dict[str, Any]:
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for step in range(max_steps):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return {
                "vulnerable": True,
                "check": "Fermat Close-Primes Audit",
                "steps_to_factor": step + 1,
                "recommendation": "أعد توليد المفتاح بمولد عشوائي مشفر (CSPRNG) يضمن تباعد p و q.",
            }
        a += 1
    return {"vulnerable": False, "check": "Fermat Close-Primes Audit", "message": "العاملان الأوليان متباعدان بشكل سليم ضمن نطاق الفحص."}


def check_wiener_small_d(e: int, n: int) -> Dict[str, Any]:
    num, den = e, n
    cf = []
    while den:
        q = num // den
        cf.append(q)
        num, den = den, num - q * den

    n1, n2, d1, d2 = 1, 0, 0, 1
    for q in cf:
        k = q * n1 + n2
        d = q * d1 + d2
        n2, n1, d2, d1 = n1, k, d1, d
        if k > 0 and (e * d - 1) % k == 0:
            phi = (e * d - 1) // k
            s = n - phi + 1
            discr = s * s - 4 * n
            if discr >= 0:
                t = math.isqrt(discr)
                if t * t == discr and (s + t) % 2 == 0:
                    p, q_val = (s + t) // 2, (s - t) // 2
                    if p * q_val == n:
                        return {
                            "vulnerable": True,
                            "check": "Wiener Small-Exponent Audit",
                            "d_bit_length": d.bit_length(),
                            "recommendation": "استخدم e = 65537 ولا تقم باختيار أس خاص d صغير.",
                        }
    return {"vulnerable": False, "check": "Wiener Small-Exponent Audit", "message": "المفتاح الخاص d يحقق حد الأمان ضد تقريب الكسور المستمرة."}


def check_shared_primes(moduli: List[int]) -> Dict[str, Any]:
    collisions = []
    for i in range(len(moduli)):
        for j in range(i + 1, len(moduli)):
            n1, n2 = moduli[i], moduli[j]
            if n1 <= 1 or n2 <= 1:
                continue
            g = math.gcd(n1, n2)
            if n1 == n2:
                collisions.append({
                    "key_index_1": i + 1,
                    "key_index_2": j + 1,
                    "collision_type": "duplicate_modulus",
                    "shared_factor_bits": g.bit_length(),
                })
            elif g > 1:
                collisions.append({
                    "key_index_1": i + 1,
                    "key_index_2": j + 1,
                    "collision_type": "shared_prime_factor",
                    "shared_factor_bits": g.bit_length(),
                })
    if collisions:
        has_dup = any(c["collision_type"] == "duplicate_modulus" for c in collisions)
        has_shared = any(c["collision_type"] == "shared_prime_factor" for c in collisions)
        if has_dup and not has_shared:
            rec = "تم اكتشاف تكرار مطابق لمعامل RSA (Duplicate Modulus)! يجب إلغاء المفاتيح المكررة وتوليد مفتاح فريد لكل جهة."
        else:
            rec = "تم اكتشاف عامل أولي مشترك أو معامل مكرر! يجب إلغاء المفاتيح المتأثرة فوراً وإعادة توليدها."
        return {
            "vulnerable": True,
            "check": "Batch GCD Shared-Prime Audit",
            "collisions": collisions,
            "recommendation": rec,
        }
    return {"vulnerable": False, "check": "Batch GCD Shared-Prime Audit", "message": "لا يوجد أي عامل أولي مشترك أو تكرار بين المفاتيح المفحوصة."}


# ==========================================
# 5. واجهات الويب والـ APIs
# ==========================================
SHARED_HEAD = """
<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="UTF-8">
<title>CryptoRadar v2.0 | الفحص الدلالي والتدقيق المتقدم</title>
<style>
  * { box-sizing: border-box; }
  body {
      font-family: 'Segoe UI', Tahoma, sans-serif;
      background: linear-gradient(135deg, #0f172a 0%, #1e1b4b 100%);
      color: #e2e8f0; margin: 0; padding: 0; min-height: 100vh;
  }
  nav {
      background: rgba(15, 23, 42, 0.95); backdrop-filter: blur(10px);
      padding: 16px 30px; display: flex; justify-content: space-between; align-items: center;
      border-bottom: 1px solid #334155; position: sticky; top: 0; z-index: 10; flex-wrap: wrap; gap: 10px;
  }
  nav a {
      color: #94a3b8; text-decoration: none; padding: 8px 14px; border-radius: 8px;
      font-weight: 600; transition: 0.2s; font-size: 14px;
  }
  nav a:hover, nav a.active { background: #3b82f6; color: #fff; }
  .container { max-width: 1200px; margin: 30px auto; padding: 0 20px; }
  .card {
      background: rgba(30, 41, 59, 0.85); border: 1px solid #334155;
      border-radius: 14px; padding: 24px; margin-bottom: 24px;
  }
  textarea, input, select {
      width: 100%; background: #0f172a; color: #f8fafc; border: 1px solid #475569;
      border-radius: 8px; padding: 12px; font-family: monospace; font-size: 14px; margin-top: 8px;
  }
  .btn {
      background: linear-gradient(90deg, #3b82f6, #6366f1); color: #fff; border: none;
      padding: 11px 22px; border-radius: 8px; font-weight: bold; cursor: pointer; font-size: 14px;
  }
  .btn-secondary { background: #334155; color: #e2e8f0; }
  .btn-success { background: #10b981; color: #0f172a; }
  .badge { padding: 4px 10px; border-radius: 6px; font-size: 12px; font-weight: bold; }
  .CRITICAL { background: #ef4444; color: #fff; }
  .HIGH { background: #f97316; color: #fff; }
  .MEDIUM { background: #eab308; color: #0f172a; }
  pre {
      background: #090d16; padding: 14px; border-radius: 8px; overflow-x: auto;
      border: 1px solid #1e293b; direction: ltr; text-align: left; color: #38bdf8;
  }
  table { width: 100%; border-collapse: collapse; margin-top: 15px; }
  th, td { padding: 12px; border-bottom: 1px solid #334155; text-align: right; }
  th { color: #93c5fd; }
</style>
</head>
<body>
<nav>
  <div style="font-weight:bold; font-size:18px; color:#60a5fa;">🛡️ CryptoRadar v2.0</div>
  <div>
    <a href="/">🏠 الرئيسية (7 صفحات)</a>
    <a href="/v2/scanner">🔍 الفاحص الدلالي (AST + GitHub)</a>
    <a href="/v2/rsa-audit">🔐 تدقيق RSA المتقدم</a>
    <a href="/v2/history">📊 سجل الفحوصات (SQLite)</a>
  </div>
</nav>
<div class="container">
"""

SHARED_FOOT = "</div></body></html>"


@router.get("/scanner", response_class=HTMLResponse)
def scanner_page():
    html = SHARED_HEAD + """
    <div class="card">
      <h2>🌐 فحص مستودع GitHub مباشرة (Repository Audit)</h2>
      <p style="color:#94a3b8;">أدخل رابط أي مستودع عام على GitHub لفحص ملفات البايثون بداخله وتوليد تقرير CBOM و SARIF موحّد.</p>
      <div style="display:flex; gap:10px; flex-wrap:wrap; align-items:center;">
        <input type="text" id="githubUrl" style="flex:1; min-width:260px; margin-top:0;" placeholder="https://github.com/owner/repository">
        <button class="btn" onclick="runGithubScan()">🔎 فحص مستودع GitHub</button>
      </div>
    </div>

    <div class="card">
      <h2>🔍 محرك الفحص الدلالي للكود المحلي (AST + الإصلاح التلقائي + CBOM / SARIF)</h2>
      <p style="color:#94a3b8;">يكتشف MD5/SHA-1، مفاتيح RSA &lt; 2048، وضع AES-ECB، إعادة استخدام Nonce/IV الثابت، والمفاتيح المكشوفة.</p>
      <div style="display:flex; gap:12px; flex-wrap:wrap; margin-bottom:12px;">
        <input type="file" id="pyFile" accept=".py" style="max-width:320px;" onchange="loadFile(event)">
        <button class="btn btn-secondary" onclick="loadSample()">🧪 تحميل عينة كود مصابة (تشمل Static Nonce)</button>
      </div>
      <input type="text" id="filename" value="sample_app.py" placeholder="اسم الملف">
      <textarea id="codeInput" rows="12" placeholder="الصق كود بايثون هنا أو ارفع ملفاً..."></textarea>
      <div style="margin-top:14px; display:flex; gap:10px; flex-wrap:wrap;">
        <button class="btn" onclick="runScan()">🚀 بدء الفحص الدلالي</button>
        <button class="btn btn-success" id="btnCbom" style="display:none;" onclick="downloadJson('cbom')">📥 تحميل CBOM (CycloneDX)</button>
        <button class="btn btn-secondary" id="btnSarif" style="display:none;" onclick="downloadJson('sarif')">📥 تحميل SARIF (GitHub CI/CD)</button>
      </div>
    </div>
    <div id="resultsArea"></div>

    <script>
      let lastReport = null;

      function loadFile(e) {
        const file = e.target.files[0];
        if (!file) return;
        document.getElementById('filename').value = file.name;
        const reader = new FileReader();
        reader.onload = ev => document.getElementById('codeInput').value = ev.target.result;
        reader.readAsText(file);
      }

      function loadSample() {
        document.getElementById('filename').value = "vulnerable_service.py";
        document.getElementById('codeInput').value = `import hashlib, random
from Crypto.Cipher import AES
from Crypto.PublicKey import RSA

# تعليق يحتوي كلمة MD5 ولن يسبب إنذاراً كاذباً بفضل AST
JWT_SECRET = "SuperSecretKey2026"

def hash_password(pwd):
    return hashlib.md5(pwd.encode()).hexdigest()

def create_rsa():
    return RSA.generate(1024)

def encrypt_ecb(key, data):
    cipher = AES.new(key, AES.MODE_ECB)
    return cipher.encrypt(data)

def encrypt_static_nonce(key, data):
    cipher = AES.new(key, AES.MODE_GCM, nonce=b"123456789012")
    return cipher.encrypt(data)
`;
      }

      function renderReport(data) {
        lastReport = data;
        const out = document.getElementById('resultsArea');
        if (data.error) {
          out.innerHTML = `<div class="card" style="border-color:#ef4444;">❌ ${data.error}</div>`;
          return;
        }
        document.getElementById('btnCbom').style.display = 'inline-block';
        document.getElementById('btnSarif').style.display = 'inline-block';

        const extra = data.scanned_files_count ? ` (تم فحص ${data.scanned_files_count} ملف بايثون)` : "";
        let html = `<div class="card"><h3>النتيجة: ${data.score}/100 — تم اكتشاف ${data.findings.length} ثغرة${extra} (تم الحفظ في السجل ✅)</h3></div>`;
        data.findings.forEach((f, idx) => {
          html += `
          <div class="card">
            <div style="display:flex; justify-content:space-between; align-items:center;">
              <strong><span class="badge ${f.severity}">${f.severity}</span> ${f.algorithm} — <code>${f.file}</code> : السطر ${f.line} (${f.cwe})</strong>
              <button class="btn btn-secondary" onclick="copyFix(${idx})">📋 نسخ الحل الآمن</button>
            </div>
            <p>${f.issue}</p>
            <small style="color:#94a3b8;">الكود المكتشف:</small>
            <pre>${f.snippet}</pre>
            <small style="color:#34d399;">الإصلاح الآمن المقترح:</small>
            <pre id="fix_${idx}" style="color:#34d399;">${f.fix_code}</pre>
          </div>`;
        });
        out.innerHTML = html;
      }

      async function runScan() {
        const code = document.getElementById('codeInput').value;
        const filename = document.getElementById('filename').value || "code.py";
        const res = await fetch('/v2/api/scan', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({code, filename})
        });
        renderReport(await res.json());
      }

      async function runGithubScan() {
        const repo_url = document.getElementById('githubUrl').value;
        document.getElementById('resultsArea').innerHTML = `<div class="card">⏳ جاري جلب وفحص ملفات المستودع من GitHub...</div>`;
        const res = await fetch('/v2/api/scan-github', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({repo_url})
        });
        renderReport(await res.json());
      }

      function copyFix(idx) {
        const text = document.getElementById('fix_' + idx).innerText;
        navigator.clipboard.writeText(text);
        alert("تم نسخ كود الإصلاح الآمن!");
      }

      function downloadJson(type) {
        if (!lastReport) return;
        const payload = type === 'cbom' ? lastReport.cbom : lastReport.sarif;
        const safeName = lastReport.filename.replace(/[^a-zA-Z0-9._-]/g, '_');
        const blob = new Blob([JSON.stringify(payload, null, 2)], {type: 'application/json'});
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = `${type}_${safeName}.json`;
        a.click();
      }
    </script>
    """ + SHARED_FOOT
    return HTMLResponse(html)


@router.post("/api/scan")
async def api_v2_scan(request: Request):
    body = await request.json()
    code = body.get("code", "")
    filename = body.get("filename", "code.py")
    if not code.strip():
        return JSONResponse({"error": "الرجاء إدخال كود بايثون للفحص."}, status_code=400)
    return analyze_source_ast(code, filename)


@router.post("/api/scan-github")
async def api_v2_scan_github(request: Request):
    body = await request.json()
    repo_url = body.get("repo_url", "")
    if not repo_url.strip():
        return JSONResponse({"error": "الرجاء إدخال رابط مستودع GitHub."}, status_code=400)
    return scan_github_repo(repo_url)


@router.get("/rsa-audit", response_class=HTMLResponse)
def rsa_audit_page():
    html = SHARED_HEAD + """
    <div class="card">
      <h2>🔐 مختبر تدقيق متانة مفاتيح RSA (Fermat / Wiener / Batch GCD)</h2>
      <p style="color:#94a3b8;">فحوصات رياضية للتحقق من سلامة توليد مفاتيح RSA واكتشاف الأخطاء الشائعة في التوليد.</p>

      <h3>1. فحص تقارب الأعداد الأولية (Fermat Close-Primes)</h3>
      <input type="text" id="fermatN" value="1000000016000000063" placeholder="أدخل N">
      <button class="btn" style="margin-top:8px;" onclick="runAudit('fermat')">فحص Fermat</button>

      <h3 style="margin-top:24px;">2. فحص صغر الأس الخاص (Wiener's Continued Fractions)</h3>
      <input type="text" id="wienerN" value="90581" placeholder="أدخل N">
      <input type="text" id="wienerE" value="17993" placeholder="أدخل e">
      <button class="btn" style="margin-top:8px;" onclick="runAudit('wiener')">فحص Wiener</button>

      <h3 style="margin-top:24px;">3. فحص العوامل المشتركة بين عدة مفاتيح (Batch GCD)</h3>
      <textarea id="gcdList" rows="3" placeholder="أدخل كل مفتاح N في سطر منفصل">3233
3599</textarea>
      <button class="btn" style="margin-top:8px;" onclick="runAudit('gcd')">فحص Batch GCD</button>
    </div>
    <div id="auditOut"></div>

    <script>
      async function runAudit(mode) {
        let payload = {mode};
        if (mode === 'fermat') payload.n = document.getElementById('fermatN').value;
        if (mode === 'wiener') {
          payload.n = document.getElementById('wienerN').value;
          payload.e = document.getElementById('wienerE').value;
        }
        if (mode === 'gcd') {
          payload.moduli = document.getElementById('gcdList').value.split('\\n').map(s => s.trim()).filter(Boolean);
        }
        const res = await fetch('/v2/api/rsa-audit', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify(payload)
        });
        const data = await res.json();
        document.getElementById('auditOut').innerHTML = `<div class="card"><h3>نتيجة التدقيق:</h3><pre>${JSON.stringify(data, null, 2)}</pre></div>`;
      }
    </script>
    """ + SHARED_FOOT
    return HTMLResponse(html)


@router.post("/api/rsa-audit")
async def api_v2_rsa_audit(request: Request):
    body = await request.json()
    mode = body.get("mode")
    try:
        if mode == "fermat":
            return check_fermat_proximity(int(body["n"]))
        if mode == "wiener":
            return check_wiener_small_d(int(body["e"]), int(body["n"]))
        if mode == "gcd":
            moduli = [int(x) for x in body.get("moduli", [])]
            return check_shared_primes(moduli)
    except Exception as exc:
        return JSONResponse({"error": f"خطأ في المدخلات الرقمية: {exc}"}, status_code=400)
    return JSONResponse({"error": "نوع فحص غير معروف"}, status_code=400)


def _render_score_chart_svg(rows_desc: List[tuple]) -> str:
    if not rows_desc:
        return ""
    chronological = list(reversed(rows_desc))
    w, h, pad = 900, 220, 36
    n = len(chronological)
    points = []
    circles = []
    labels = []

    for idx, r in enumerate(chronological):
        x = pad + (idx * (w - 2 * pad) / max(1, n - 1)) if n > 1 else w / 2
        score = r[3]
        y = h - pad - (score / 100.0) * (h - 2 * pad)
        points.append(f"{x:.1f},{y:.1f}")
        dot_color = "#34d399" if score >= 80 else ("#f97316" if score >= 50 else "#ef4444")
        circles.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="5" fill="{dot_color}" stroke="#0f172a" stroke-width="2" />')
        labels.append(f'<text x="{x:.1f}" y="{y - 10:.1f}" fill="#e2e8f0" font-size="11" text-anchor="middle">{score}</text>')

    polyline = f'<polyline fill="none" stroke="#38bdf8" stroke-width="3" points="{" ".join(points)}" />' if n > 1 else ""
    return f"""
    <div class="card">
      <h3>📈 منحنى تطور درجة أمان الكود عبر الزمن</h3>
      <svg viewBox="0 0 {w} {h}" style="width:100%; height:auto; background:#0b1120; border-radius:10px; border:1px solid #1e293b;">
        <line x1="{pad}" y1="{pad}" x2="{w - pad}" y2="{pad}" stroke="#1e293b" stroke-dasharray="4" />
        <line x1="{pad}" y1="{h / 2}" x2="{w - pad}" y2="{h / 2}" stroke="#1e293b" stroke-dasharray="4" />
        <line x1="{pad}" y1="{h - pad}" x2="{w - pad}" y2="{h - pad}" stroke="#334155" />
        <text x="10" y="{pad + 4}" fill="#64748b" font-size="11">100</text>
        <text x="14" y="{h / 2 + 4}" fill="#64748b" font-size="11">50</text>
        <text x="20" y="{h - pad + 4}" fill="#64748b" font-size="11">0</text>
        {polyline}
        {"".join(circles)}
        {"".join(labels)}
      </svg>
    </div>
    """


@router.get("/history", response_class=HTMLResponse)
def history_page():
    init_history_db()
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT id, timestamp, filename, score, critical_count, high_count, total_findings FROM scan_history ORDER BY id DESC LIMIT 50"
    ).fetchall()
    conn.close()

    chart_html = _render_score_chart_svg(rows)
    table_rows = ""
    for r in rows:
        color = "#34d399" if r[3] >= 80 else ("#f97316" if r[3] >= 50 else "#ef4444")
        table_rows += f"""
        <tr>
          <td>#{r[0]}</td>
          <td>{r[1]}</td>
          <td><code>{r[2]}</code></td>
          <td style="color:{color}; font-weight:bold;">{r[3]}/100</td>
          <td>{r[4]}</td>
          <td>{r[5]}</td>
          <td>{r[6]}</td>
        </tr>"""

    if not table_rows:
        table_rows = '<tr><td colspan="7" style="text-align:center; color:#94a3b8;">لا توجد فحوصات مسجلة بعد. ابدأ من صفحة الفاحص الدلالي.</td></tr>'

    html = SHARED_HEAD + chart_html + f"""
    <div class="card">
      <h2>📊 سجل الفحوصات التاريخي (SQLite Scan History)</h2>
      <p style="color:#94a3b8;">يتم حفظ جميع الفحوصات تلقائياً لمقارنة تحسّن أمان المشروع عبر الزمن.</p>
      <table>
        <thead>
          <tr>
            <th>ID</th><th>التاريخ والوقت</th><th>اسم الملف / المستودع</th><th>درجة الأمان</th>
            <th>Critical</th><th>High</th><th>إجمالي الثغرات</th>
          </tr>
        </thead>
        <tbody>{table_rows}</tbody>
      </table>
    </div>
    """ + SHARED_FOOT
    return HTMLResponse(html)
