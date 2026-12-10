import contextlib
import importlib.util
import inspect
import io
import math
import os
import random
import subprocess
import sys
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
import uvicorn

ROOT_DIR = Path(__file__).resolve().parent.parent
LABS_DIR = ROOT_DIR / "m2_prove"

app = FastAPI(title="CryptoRadar - RSA & Live Lab Workstation")


def _is_prime(n: int, k: int = 16) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits: int) -> int:
    while True:
        cand = random.getrandbits(bits) | (1 << (bits - 1)) | 1
        if _is_prime(cand):
            return cand


def _next_prime(n: int) -> int:
    if n % 2 == 0:
        n += 1
    while not _is_prime(n):
        n += 2
    return n


def _iroot(n: int, k: int) -> int:
    if n <= 0:
        return 0
    low, high = 1, 1 << ((n.bit_length() + k - 1) // k + 1)
    while low < high:
        mid = (low + high + 1) // 2
        if mid ** k <= n:
            low = mid
        else:
            high = mid - 1
    return low


def _wiener_attack(e: int, n: int):
    cf = []
    num, den = e, n
    while den:
        q = num // den
        cf.append(q)
        num, den = den, num % den

    p0, p1 = 1, cf[0]
    q0, q1 = 0, 1
    for a in cf[1:]:
        p0, p1 = p1, a * p1 + p0
        q0, q1 = q1, a * q1 + q0
        k, d = p1, q1
        if k == 0 or d % 2 == 0:
            continue
        if (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        b = n - phi + 1
        disc = b * b - 4 * n
        if disc >= 0:
            sq = math.isqrt(disc)
            if sq * sq == disc and (b + sq) % 2 == 0:
                p = (b + sq) // 2
                q = (b - sq) // 2
                if p * q == n and p > 1 and q > 1:
                    return p, q, d
    return None


def _fermat_attack(n: int, max_steps: int = 200000):
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_steps):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if p > 1 and p * q == n:
                return p, q
        a += 1
    return None


def _pollard_p1(n: int, B: int = 10000):
    a = 2
    for j in range(2, B):
        a = pow(a, j, n)
        if j % 50 == 0:
            g = math.gcd(a - 1, n)
            if 1 < g < n:
                return g, n // g
    g = math.gcd(a - 1, n)
    if 1 < g < n:
        return g, n // g
    return None


def _pollard_rho(n: int, max_iter: int = 150000):
    if n % 2 == 0:
        return 2, n // 2
    for c in (1, 2, 3, 5):
        x, y, d = 2, 2, 1
        steps = 0
        while d == 1 and steps < max_iter:
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = math.gcd(abs(x - y), n)
            steps += 1
        if 1 < d < n:
            return d, n // d
    return None


def _layout(title: str, active: str, content: str) -> str:
    c_style = "background:#dc2626;color:#fff;" if active == "cracker" else "background:#1e293b;color:#e2e8f0;"
    l_style = "background:#0284c7;color:#fff;" if active == "live" else "background:#1e293b;color:#e2e8f0;"
    return f"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{title} — CryptoRadar</title>
  <style>
    body {{
      margin: 0;
      background: #0b1120;
      color: #f8fafc;
      font-family: "Segoe UI", Tahoma, Arial, sans-serif;
    }}
    .topbar {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      flex-wrap: wrap;
      gap: 12px;
      padding: 14px 24px;
      background: #0f172a;
      border-bottom: 1px solid #1e293b;
    }}
    .brand {{
      font-size: 18px;
      font-weight: bold;
      color: #38bdf8;
    }}
    .nav a {{
      text-decoration: none;
      padding: 8px 14px;
      border-radius: 8px;
      font-weight: bold;
      font-size: 14px;
      margin-left: 8px;
      border: 1px solid #334155;
      display: inline-block;
    }}
    .container {{
      max-width: 1220px;
      margin: 24px auto;
      padding: 0 18px;
    }}
  </style>
</head>
<body>
  <div class="topbar">
    <div class="brand">🛡️ CryptoRadar — مختبر RSA والاختبار الحي</div>
    <div class="nav">
      <a href="/cracker" style="{c_style}">🔓 مختبر فك RSA</a>
      <a href="/live-lab" style="{l_style}">⚡ المختبر الحي</a>
    </div>
  </div>
  <div class="container">
    {content}
  </div>
</body>
</html>"""


@app.get("/", response_class=HTMLResponse)
async def root_page():
    return await cracker_page()


@app.post("/api/rsa/generate")
async def api_rsa_generate(request: Request):
    data = await request.json()
    vuln_type = data.get("type", "fermat")
    msg_text = data.get("message", "CRYPTO_RADAR_2026")
    m_int = int.from_bytes(msg_text.encode("utf-8"), "big")

    if vuln_type == "fermat":
        p = _gen_prime(256)
        q = _next_prime(p + random.randint(1000, 50000))
        e = 65537
        desc = "مفتاح 512-bit مع عاملين أوليين متقاربين (Fermat)"
    elif vuln_type == "wiener":
        while True:
            p = _gen_prime(256)
            q = _gen_prime(256)
            if p == q:
                continue
            n = p * q
            phi = (p - 1) * (q - 1)
            d = _gen_prime(64)
            if math.gcd(d, phi) == 1:
                e = pow(d, -1, phi)
                break
        desc = "مفتاح 512-bit مع أس خاص صغير d (Wiener)"
    elif vuln_type == "pollard_p1":
        while True:
            prod = 2
            for sp in (3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97):
                prod *= sp ** random.randint(1, 2)
            if _is_prime(prod + 1):
                p = prod + 1
                break
        q = _gen_prime(128)
        e = 65537
        desc = "مفتاح 256-bit مع p-1 أملس العوامل (Pollard p-1)"
    elif vuln_type == "small_e":
        p = _gen_prime(256)
        q = _gen_prime(256)
        e = 3
        desc = "مفتاح 512-bit بأس عام e=3 بدون حشو"
    elif vuln_type == "classic":
        p = _gen_prime(32)
        q = _gen_prime(32)
        e = 65537
        desc = "مفتاح 64-bit (Pollard Rho)"
    else:
        p = _gen_prime(512)
        q = _gen_prime(512)
        e = 65537
        desc = "مفتاح 1024-bit سليم رياضياً (عينة محصّنة)"

    n = p * q
    if m_int >= n:
        m_int = m_int % (n - 1)
    c_int = pow(m_int, e, n)

    return JSONResponse({
        "n": str(n),
        "e": str(e),
        "c": str(c_int),
        "bits": n.bit_length(),
        "description": desc,
    })


@app.post("/api/rsa/crack")
async def api_rsa_crack(request: Request):
    data = await request.json()
    try:
        n = int(str(data.get("n", "")).strip())
        e = int(str(data.get("e", "65537")).strip())
        c_raw = str(data.get("c", "")).strip()
        c = int(c_raw) if c_raw else None
    except ValueError:
        return JSONResponse({"success": False, "error": "أدخل أرقاماً صحيحة لـ N و e و C."})

    mode = data.get("mode", "auto")
    t0 = time.perf_counter()
    logs = [f"[*] بدء التحليل على معامل بطول {n.bit_length()} بت..."]
    p = q = d = None
    attack_used = None

    if c is not None and e <= 17 and mode in ("auto", "small_e"):
        logs.append(f"[1] فحص الجذر الصحيح للأس e={e}...")
        root = _iroot(c, e)
        if pow(root, e) == c:
            elapsed = (time.perf_counter() - t0) * 1000
            try:
                decoded = root.to_bytes((root.bit_length() + 7) // 8, "big").decode("utf-8", errors="replace")
            except Exception:
                decoded = str(root)
            return JSONResponse({
                "success": True,
                "attack": f"Small Exponent Root (e={e})",
                "bits": n.bit_length(),
                "time_ms": round(elapsed, 3),
                "p": "غير مطلوب",
                "q": "غير مطلوب",
                "d": "غير مطلوب",
                "plaintext": decoded,
                "logs": logs + ["[🔥] تم استخراج الرسالة مباشرة بالجذر الصحيح."],
            })

    if mode in ("auto", "wiener"):
        logs.append("[2] تجربة هجوم Wiener بالكسور المستمرة...")
        res = _wiener_attack(e, n)
        if res:
            p, q, d = res
            attack_used = "Wiener Continued Fractions"

    if p is None and mode in ("auto", "fermat"):
        logs.append("[3] تجربة هجوم Fermat لتقارب العوامل...")
        res = _fermat_attack(n)
        if res:
            p, q = res
            attack_used = "Fermat Factorization"

    if p is None and mode in ("auto", "pollard_p1"):
        logs.append("[4] تجربة هجوم Pollard's p-1...")
        res = _pollard_p1(n)
        if res:
            p, q = res
            attack_used = "Pollard's p-1"

    if p is None and mode in ("auto", "rho"):
        logs.append("[5] تجربة هجوم Pollard's Rho...")
        res = _pollard_rho(n)
        if res:
            p, q = res
            attack_used = "Pollard's Rho"

    elapsed = (time.perf_counter() - t0) * 1000
    if p and q:
        if p > q:
            p, q = q, p
        phi = (p - 1) * (q - 1)
        if d is None:
            d = pow(e, -1, phi)
        plaintext = "لم يُدخل نص مشفر C"
        if c is not None:
            m_val = pow(c, d, n)
            try:
                plaintext = m_val.to_bytes((m_val.bit_length() + 7) // 8, "big").decode("utf-8", errors="replace")
            except Exception:
                plaintext = str(m_val)
        logs.append(f"[🔥] نجح الهجوم ({attack_used}) خلال {elapsed:.2f} ms.")
        return JSONResponse({
            "success": True,
            "attack": attack_used,
            "bits": n.bit_length(),
            "time_ms": round(elapsed, 3),
            "p": str(p),
            "q": str(q),
            "d": str(d),
            "plaintext": plaintext,
            "logs": logs,
        })

    logs.append("[🛡️] لم تنجح الهجمات الكلاسيكية المختبرة ضمن الحدود المحددة.")
    return JSONResponse({
        "success": False,
        "bits": n.bit_length(),
        "time_ms": round(elapsed, 3),
        "error": "المفتاح مقاوم للهجمات الكلاسيكية المختبرة (يتطلب موارد كمومية / ترحيل إلى PQC).",
        "logs": logs,
    })


@app.get("/cracker", response_class=HTMLResponse)
async def cracker_page():
    body = """
    <h1 style="margin-top:0;">🔓 مختبر تحليل وكسر RSA</h1>
    <p style="color:#94a3b8;">ولّد هدفاً ضعيفاً أو عينة محصّنة، شفّر رسالة، ثم أطلق محرك الكسر لترى النتيجة مباشرة.</p>

    <div style="background:#1e293b; border:1px solid #334155; border-radius:10px; padding:16px; margin-bottom:18px;">
      <div style="display:flex; gap:10px; flex-wrap:wrap; margin-bottom:12px; align-items:center;">
        <label style="font-weight:bold;">الرسالة السرية:</label>
        <input id="secret_msg" type="text" value="CRYPTO_RADAR_SECRET_2026" style="flex:1; min-width:220px; background:#0f172a; color:#4ade80; border:1px solid #475569; padding:8px 12px; border-radius:6px; font-family:monospace;" />
      </div>
      <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(170px, 1fr)); gap:10px;">
        <button type="button" onclick="genTarget('fermat')" style="background:#0284c7; color:#fff; border:none; padding:10px; border-radius:6px; cursor:pointer; font-weight:bold;">Fermat (512-bit)</button>
        <button type="button" onclick="genTarget('wiener')" style="background:#7c3aed; color:#fff; border:none; padding:10px; border-radius:6px; cursor:pointer; font-weight:bold;">Wiener (512-bit)</button>
        <button type="button" onclick="genTarget('pollard_p1')" style="background:#d97706; color:#fff; border:none; padding:10px; border-radius:6px; cursor:pointer; font-weight:bold;">Pollard p-1 (256-bit)</button>
        <button type="button" onclick="genTarget('small_e')" style="background:#db2777; color:#fff; border:none; padding:10px; border-radius:6px; cursor:pointer; font-weight:bold;">Small e=3 (512-bit)</button>
        <button type="button" onclick="genTarget('classic')" style="background:#059669; color:#fff; border:none; padding:10px; border-radius:6px; cursor:pointer; font-weight:bold;">Classic (64-bit)</button>
        <button type="button" onclick="genTarget('strong')" style="background:#334155; color:#f8fafc; border:1px solid #64748b; padding:10px; border-radius:6px; cursor:pointer; font-weight:bold;">محصّن (1024-bit)</button>
      </div>
      <div id="gen_status" style="margin-top:10px; color:#facc15; font-size:13px;"></div>
    </div>

    <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(320px, 1fr)); gap:18px;">
      <div style="background:#1e293b; border:1px solid #334155; border-radius:10px; padding:16px;">
        <h3 style="margin-top:0;">بيانات المفتاح والنص المشفر</h3>
        <label style="display:block; color:#94a3b8; font-size:13px;">N:</label>
        <textarea id="rsa_n" rows="3" style="width:100%; background:#0f172a; color:#38bdf8; border:1px solid #475569; border-radius:6px; padding:8px; font-family:monospace; box-sizing:border-box;"></textarea>

        <div style="display:grid; grid-template-columns:1fr 2fr; gap:10px; margin-top:10px;">
          <div>
            <label style="display:block; color:#94a3b8; font-size:13px;">e:</label>
            <input id="rsa_e" type="text" value="65537" style="width:100%; background:#0f172a; color:#fff; border:1px solid #475569; border-radius:6px; padding:8px; font-family:monospace; box-sizing:border-box;" />
          </div>
          <div>
            <label style="display:block; color:#94a3b8; font-size:13px;">وضع الهجوم:</label>
            <select id="attack_mode" style="width:100%; background:#0f172a; color:#facc15; border:1px solid #475569; border-radius:6px; padding:8px; font-weight:bold;">
              <option value="auto">تلقائي شامل (Auto)</option>
              <option value="fermat">Fermat</option>
              <option value="wiener">Wiener</option>
              <option value="pollard_p1">Pollard p-1</option>
              <option value="small_e">Small e</option>
              <option value="rho">Pollard Rho</option>
            </select>
          </div>
        </div>

        <label style="display:block; color:#94a3b8; font-size:13px; margin-top:10px;">C:</label>
        <textarea id="rsa_c" rows="3" style="width:100%; background:#0f172a; color:#f472b6; border:1px solid #475569; border-radius:6px; padding:8px; font-family:monospace; box-sizing:border-box;"></textarea>

        <button type="button" onclick="launchCrack()" style="width:100%; margin-top:14px; background:#dc2626; color:#fff; border:none; padding:12px; border-radius:8px; font-size:15px; font-weight:bold; cursor:pointer;">
          🚀 بدء فك RSA واستخراج المفتاح الخاص
        </button>
      </div>

      <div style="background:#0f172a; border:1px solid #334155; border-radius:10px; padding:16px;">
        <h3 style="margin-top:0;">النتيجة</h3>
        <div id="banner" style="padding:10px; border-radius:6px; background:#1e293b; color:#cbd5e1; margin-bottom:10px; font-weight:bold;">بانتظار التنفيذ...</div>
        <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px; margin-bottom:10px; font-size:13px;">
          <div style="background:#1e293b; padding:8px; border-radius:6px;">الطول: <strong id="res_bits">-</strong></div>
          <div style="background:#1e293b; padding:8px; border-radius:6px;">الزمن: <strong id="res_time">-</strong></div>
        </div>
        <div style="background:#020617; border:1px solid #1e293b; padding:10px; border-radius:6px; margin-bottom:10px;">
          <div style="color:#94a3b8; font-size:12px;">النص المفكوك:</div>
          <div id="res_plain" style="color:#4ade80; font-family:monospace; font-weight:bold; word-break:break-all; margin-top:4px;">---</div>
        </div>
        <div style="background:#1e293b; padding:10px; border-radius:6px; font-family:monospace; font-size:12px; max-height:140px; overflow-y:auto;">
          <div>p = <span id="res_p">-</span></div>
          <div>q = <span id="res_q">-</span></div>
          <div>d = <span id="res_d">-</span></div>
        </div>
        <pre id="logs" style="background:#020617; color:#22c55e; border:1px solid #334155; padding:10px; border-radius:6px; height:110px; overflow-y:auto; margin-top:10px; font-size:12px; direction:ltr; text-align:left; white-space:pre-wrap;"></pre>
      </div>
    </div>

    <script>
      async function genTarget(type) {
        const msg = document.getElementById('secret_msg').value || 'SECRET';
        document.getElementById('gen_status').textContent = '⏳ جاري التوليد...';
        const res = await fetch('/api/rsa/generate', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({type, message: msg})
        });
        const data = await res.json();
        document.getElementById('rsa_n').value = data.n;
        document.getElementById('rsa_e').value = data.e;
        document.getElementById('rsa_c').value = data.c;
        document.getElementById('gen_status').textContent = '✅ ' + data.description;
      }

      async function launchCrack() {
        const payload = {
          n: document.getElementById('rsa_n').value,
          e: document.getElementById('rsa_e').value,
          c: document.getElementById('rsa_c').value,
          mode: document.getElementById('attack_mode').value
        };
        document.getElementById('banner').textContent = '⏳ جاري التحليل...';
        const res = await fetch('/api/rsa/crack', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify(payload)
        });
        const data = await res.json();
        document.getElementById('logs').textContent = (data.logs || []).join('\n');
        document.getElementById('res_bits').textContent = (data.bits || '-') + ' bits';
        document.getElementById('res_time').textContent = (data.time_ms || '-') + ' ms';
        if (data.success) {
          document.getElementById('banner').style.background = '#052e16';
          document.getElementById('banner').style.color = '#4ade80';
          document.getElementById('banner').textContent = '🔥 تم الكسر عبر: ' + data.attack;
          document.getElementById('res_plain').textContent = data.plaintext;
          document.getElementById('res_p').textContent = data.p;
          document.getElementById('res_q').textContent = data.q;
          document.getElementById('res_d').textContent = data.d;
        } else {
          document.getElementById('banner').style.background = '#451a03';
          document.getElementById('banner').style.color = '#fbbf24';
          document.getElementById('banner').textContent = '🛡️ ' + (data.error || 'لم ينجح');
          document.getElementById('res_plain').textContent = '---';
          document.getElementById('res_p').textContent = '-';
          document.getElementById('res_q').textContent = '-';
          document.getElementById('res_d').textContent = '-';
        }
      }
    </script>
    """
    return _layout("مختبر فك RSA", "cracker", body)


@app.post("/api/run-lab/{script_name}")
async def run_lab(script_name: str):
    if Path(script_name).name != script_name or not script_name.endswith(".py"):
        raise HTTPException(status_code=400, detail="اسم غير صالح")
    script_path = LABS_DIR / script_name
    if not script_path.exists():
        raise HTTPException(status_code=404, detail="الملف غير موجود")

    env = {**os.environ, "PYTHONPATH": str(ROOT_DIR)}
    proc = subprocess.run(
        [sys.executable, str(script_path)],
        capture_output=True, text=True, timeout=15, env=env, encoding="utf-8", errors="replace"
    )
    out = (proc.stdout or "") + (("\n[STDERR]\n" + proc.stderr) if proc.stderr else "")
    if not out.strip():
        spec = importlib.util.spec_from_file_location(script_path.stem, str(script_path))
        mod = importlib.util.module_from_spec(spec)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            spec.loader.exec_module(mod)
            for fn_name in ("main", "run", "run_enterprise_simulation", "demo"):
                fn = getattr(mod, fn_name, None)
                if callable(fn):
                    sig = inspect.signature(fn)
                    req = [p for p in sig.parameters.values() if p.default is inspect.Parameter.empty]
                    if not req:
                        fn()
                        break
        out = buf.getvalue() or f"تم تشغيل {script_name} بدون مخرجات طباعة."
    return JSONResponse({"script": script_name, "output": out})


@app.get("/live-lab", response_class=HTMLResponse)
async def live_lab_page():
    scripts = sorted(p.name for p in LABS_DIR.glob("*.py") if not p.name.startswith("__")) if LABS_DIR.exists() else []
    cards = ""
    for s in scripts:
        cards += f"""
        <div style="background:#1e293b; border:1px solid #334155; border-radius:8px; padding:14px;">
          <div style="font-weight:bold; margin-bottom:6px;">{s}</div>
          <button type="button" data-s="{s}" onclick="runScript(this)" style="width:100%; background:#0284c7; color:#fff; border:none; padding:9px; border-radius:6px; cursor:pointer; font-weight:bold;">
            ▶ تشغيل
          </button>
        </div>
        """
    body = f"""
    <h1 style="margin-top:0;">⚡ المختبر الحي</h1>
    <div style="display:grid; grid-template-columns:repeat(auto-fill, minmax(220px, 1fr)); gap:12px; margin-bottom:18px;">
      {cards}
    </div>
    <pre id="term" style="background:#020617; color:#22c55e; border:1px solid #334155; padding:14px; border-radius:8px; min-height:220px; direction:ltr; text-align:left; white-space:pre-wrap;">اختر مختبراً لتشغيله...</pre>
    <script>
      async function runScript(btn) {{
        const s = btn.getAttribute('data-s');
        const term = document.getElementById('term');
        term.textContent = '[*] تشغيل ' + s + '...';
        const res = await fetch('/api/run-lab/' + encodeURIComponent(s), {{method: 'POST'}});
        const data = await res.json();
        term.textContent = data.output || data.detail || 'انتهى';
      }}
    </script>
    """
    return _layout("المختبر الحي", "live", body)


if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
