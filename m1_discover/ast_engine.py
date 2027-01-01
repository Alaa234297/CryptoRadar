"""
CryptoRadar Unified Symbol-Aware AST Engine (M1 Core).
Zero web/FastAPI dependencies — shared across scanner_cli.py, m6_ui/v2_extensions.py,
sarif_exporter.py, and .githooks/pre-commit.
"""
import ast
import re
from typing import Any, Dict, List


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

    @staticmethod
    def _looks_like_regex_pattern(value: str) -> bool:
        """Only clear regex syntax: a quantified character class or a (? group."""
        if not re.search(r"\[[^\]]+\][+*?{]|\(\?[:=!<P]", value):
            return False
        try:
            re.compile(value)
        except re.error:
            return False
        return True

    @staticmethod
    def _is_unlikely_secret(name: str, value) -> bool:
        """Metadata names and sentinel-like values: report as INFO, not CRITICAL."""
        if not isinstance(value, str):
            return False
        if re.search(r"(_field|_prefix|_header|_param|_name)$|^(reason|error|msg)_", name.lower()):
            return not (len(value) >= 8 and re.search(r"\d", value) and re.search(r"[A-Za-z]", value))
        if value.lower() in ("default", "none", "null"):
            return True
        if re.fullmatch(r"_[a-z]+(_[a-z]+)+", value):
            return True
        return len(value) <= 8 and re.fullmatch(r"[a-z]+( [a-z]+)+", value) is not None

    SENSITIVE_WORDS = {"password", "passwd", "pwd", "token", "secret", "key", "otp", "pin",
                       "nonce", "salt", "iv", "session", "csrf", "auth", "reset", "verification"}

    def _is_sensitive_name(self, name: str) -> bool:
        parts = re.split(r"[_.\s-]+", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", name).lower())
        return any(x in self.SENSITIVE_WORDS or x.rstrip("s") in self.SENSITIVE_WORDS for x in parts)

    TRANSFORMS = {"str", "int", "bytes", "hex", "repr", "join", "format", "encode", "decode", "hexdigest",
                  "digest", "b64encode", "urlsafe_b64encode", "pack", "sha1", "sha256", "sha512", "md5",
                  "new", "zfill", "upper", "lower", "to_bytes"}

    @staticmethod
    def _own_nodes(scope):
        """Nodes of this scope only; nested functions are separate scopes."""
        stack = list(ast.iter_child_nodes(scope))
        while stack:
            n = stack.pop()
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            yield n
            stack.extend(ast.iter_child_nodes(n))

    def _value_nodes(self, node):
        """Follow call arguments only through value-preserving transforms."""
        yield node
        children = ast.iter_child_nodes(node)
        if isinstance(node, ast.Call):
            name = getattr(node.func, "attr", None) or getattr(node.func, "id", "")
            args = list(node.args) + [k.value for k in node.keywords]
            children = [node.func] + (args if name in self.TRANSFORMS else [])
        for child in children:
            yield from self._value_nodes(child)

    def visit_Module(self, node: ast.Module):
        """Collect calls whose value reaches a security-sensitive name (same scope, simple flow)."""
        self.sensitive_calls = set()
        scopes = [node] + [n for n in ast.walk(node) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        for scope in scopes:
            if self._is_sensitive_name(getattr(scope, "name", "")):
                self.sensitive_calls.update(id(n) for n in ast.walk(scope) if isinstance(n, ast.Call))
            sources = {}
            for stmt in self._own_nodes(scope):
                names, values = [], []
                if isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and stmt.value:
                    targets = stmt.targets if isinstance(stmt, ast.Assign) else [stmt.target]
                    for target in targets:
                        for n in ast.walk(target):
                            if isinstance(n, ast.Name):
                                names.append(n.id)
                            elif isinstance(n, ast.Attribute):
                                names.append(n.attr)
                            elif isinstance(n, ast.Constant) and isinstance(n.value, str):
                                names.append(n.value)
                    values = [stmt.value]
                elif isinstance(stmt, ast.keyword) and stmt.arg:
                    names, values = [stmt.arg], [stmt.value]
                elif (isinstance(stmt, ast.Call) and getattr(stmt.func, "attr", "") == "set_cookie"
                      and stmt.args and isinstance(stmt.args[0], ast.Constant)):
                    names = [str(stmt.args[0].value)]
                    values = stmt.args[1:2] + [k.value for k in stmt.keywords if k.arg == "value"]
                elif isinstance(stmt, ast.Dict):
                    for k, v in zip(stmt.keys, stmt.values):
                        if isinstance(k, ast.Constant) and self._is_sensitive_name(str(k.value)):
                            names.append(str(k.value))
                            values.append(v)
                if not values:
                    continue
                used = [n for v in values for n in self._value_nodes(v)]
                for name in names:
                    sources.setdefault(name, []).extend(used)
            pending = [n for n in sources if self._is_sensitive_name(n)]
            seen = set()
            while pending:
                name = pending.pop()
                if name in seen:
                    continue
                seen.add(name)
                for n in sources.get(name, []):
                    if isinstance(n, ast.Call):
                        self.sensitive_calls.add(id(n))
                    elif isinstance(n, ast.Name):
                        pending.append(n.id)
        self.benign_calls = set()
        for n in ast.walk(node):
            names = []
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                names = [n.name]
            elif isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
                for target in (n.targets if isinstance(n, ast.Assign) else [n.target]):
                    names += [getattr(x, "id", getattr(x, "attr", "")) for x in ast.walk(target)]
            if any(re.search(r"jitter|backoff|delay|sleep|retry", x.lower()) for x in names):
                self.benign_calls.update(id(c) for c in ast.walk(n) if isinstance(c, ast.Call))
        self.generic_visit(node)

    def _rng_severity(self, node):
        if id(node) in getattr(self, "sensitive_calls", set()):
            return "MEDIUM"
        return "INFO" if id(node) in getattr(self, "benign_calls", set()) else "LOW"

    def _check_secret_pair(self, key, value_node):
        words = ("secret", "private_key", "api_key", "password", "passwd", "jwt_secret", "aes_key", "token")
        if not (isinstance(value_node, ast.Constant) and isinstance(value_node.value, str)):
            return
        val = value_node.value
        if len(val) < 6 or val.lower() in words + (key.lower(),):
            return
        if not any(w in key.lower() for w in words) or self._looks_like_regex_pattern(val):
            return
        self._add(value_node.lineno,
                  "INFO" if self._is_unlikely_secret(key, val) else "CRITICAL",
                  "CR-SEC-001", "Hardcoded Secret", "CWE-798",
                  f"قيمة سرية مكتوبة مباشرة للمفتاح '{key}'.",
                  "استخدم متغيرات البيئة بدل القيمة المكتوبة.")

    def visit_Dict(self, node: ast.Dict):
        for k, v in zip(node.keys, node.values):
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                self._check_secret_pair(k.value, v)
        self.generic_visit(node)

    def visit_Attribute(self, node: ast.Attribute):
        v = node.value
        if node.attr in ("digest_size", "block_size") and isinstance(v, ast.Call) and not v.args and not v.keywords:
            return  # reads a constant, nothing is hashed
        self.generic_visit(node)

    def _check_signing_key(self, node):
        v = node.value
        if not (isinstance(v, ast.Constant) and isinstance(v.value, str)):
            return
        val = v.value
        if len(val) < 16 or not val.isascii() or " " in val or "/" in val or self._looks_like_regex_pattern(val):
            return
        for t in node.targets:
            name = getattr(t, "id", getattr(t, "attr", ""))
            low = name.lower()
            if any(w in low for w in ("secret", "password", "passwd", "token", "private_key", "api_key", "aes_key")):
                continue  # already covered by the existing secret rule
            if "sk" in low.split("_") or low.endswith("signing_key"):
                self._add(v.lineno, "INFO" if self._is_unlikely_secret(name, val) else "CRITICAL",
                          "CR-SEC-001", "Hardcoded Secret", "CWE-798",
                          f"مفتاح توقيع مكتوب مباشرة في '{name}'.",
                          "استخدم متغيرات البيئة بدل القيمة المكتوبة.")

    def visit_Assign(self, node: ast.Assign):
        self._check_signing_key(node)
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
                    val = node.value.value
                    if any(s in t_lower for s in sensitive_names) and len(val) >= 6:
                        if isinstance(val, str) and self._looks_like_regex_pattern(val):
                            pass  # نمط Regex شرعي (مثل اسم المتغير "token") — ليس سراً، تخطّي بدون إنذار
                        else:
                            self._add(
                                node.lineno, ("INFO" if self._is_unlikely_secret(target.id, val) else "CRITICAL"), "CR-SEC-001", "Hardcoded Secret", "CWE-798",
                                f"تضمين قيمة سرية مباشرة داخل المتغير '{target.id}' في الكود المصدري.",
                                f"import os\n{target.id} = os.environ.get('{target.id.upper()}')"
                            )
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        for kw in node.keywords:
            if kw.arg:
                self._check_secret_pair(kw.arg, kw.value)
        fn = self._full_name(node.func)
        fn_lower = fn.lower()

        # ب. كشف دوال الهاش المكسورة (MD5 / SHA-1) بما يشمل الأسماء المستعارة وgetattr وhashlib.new
        def _is_marked_non_security(call_node: ast.Call) -> bool:
            """Python 3.9+: hashlib.md5(data, usedforsecurity=False) غير أمني بشكل صريح."""
            for kw in call_node.keywords:
                if kw.arg == "usedforsecurity" and isinstance(kw.value, ast.Constant):
                    if kw.value.value is False:
                        return True
            return False

        if fn_lower.endswith(".md5") or fn_lower == "md5" or "md5.new" in fn_lower:
            if _is_marked_non_security(node):
                self._add(
                    node.lineno, "INFO", "CR-HASH-001", "MD5", "CWE-328",
                    "استخدام MD5 لغرض غير أمني صريح (usedforsecurity=False وفق Python 3.9+)، لا يُعد ثغرة.",
                    "لا حاجة للإصلاح — الاستخدام موسوم صراحةً كغير أمني (مثل ETag أو checksum للبيانات)."
                )
            else:
                self._add(
                    node.lineno, "HIGH", "CR-HASH-001", "MD5", "CWE-328",
                    "استخدام خوارزمية MD5 المكسورة والمعرضة لهجمات التصادم (Collision Attacks).",
                    "import hashlib\ndigest = hashlib.sha256(data).hexdigest()  # أو argon2 لكلمات المرور"
                )
        elif fn_lower.endswith(".sha1") or fn_lower == "sha1" or "sha1.new" in fn_lower:
            if _is_marked_non_security(node):
                self._add(
                    node.lineno, "INFO", "CR-HASH-002", "SHA-1", "CWE-328",
                    "استخدام SHA-1 لغرض غير أمني صريح (usedforsecurity=False وفق Python 3.9+)، لا يُعد ثغرة.",
                    "لا حاجة للإصلاح — الاستخدام موسوم صراحةً كغير أمني."
                )
            else:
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
                node.lineno, self._rng_severity(node), "CR-RNG-001", fn, "CWE-338",
                "وحدة random القياسية حتمية ولا تصلح لتوليد المفاتيح أو الرموز الأمنية.",
                "import secrets\ntoken = secrets.token_urlsafe(32)"
            )

        self.generic_visit(node)


def scan_python_source_ast(source_code: str, filename: str = "code.py") -> Dict[str, Any]:
    """Run the unified AST visitor on Python source without FastAPI or SQLite side effects."""
    try:
        parsed = ast.parse(source_code)
    except SyntaxError as exc:
        return {"error": f"SyntaxError: {exc}", "findings": [], "cbom_assets": []}
    visitor = SemanticCryptoASTVisitor(filename)
    visitor.visit(parsed)
    return {
        "filename": filename,
        "findings": visitor.findings,
        "cbom_assets": visitor.cbom_assets,
    }
