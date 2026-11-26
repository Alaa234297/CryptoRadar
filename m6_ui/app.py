"""
M6 - الواجهة الكاملة (7 صفحات)
لوحة تحكم شاملة تعرض كل نتائج CryptoRadar
"""

from fastapi import FastAPI, Form
from fastapi.responses import HTMLResponse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "m2_prove"))
from attack_orchestrator import crack_rsa_key

app = FastAPI(title="CryptoRadar Dashboard")

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")

BASE_STYLE = """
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
        border-bottom: 1px solid #334155; position: sticky; top: 0; z-index: 10; flex-wrap: wrap;
    }
    nav .logo { font-size: 20px; font-weight: bold; color: #38bdf8; }
    nav .links a { color: #94a3b8; text-decoration: none; margin-right: 16px; font-size: 13.5px; transition: color 0.2s; }
    nav .links a:hover { color: #38bdf8; }
    .container { padding: 35px; max-width: 1300px; margin: 0 auto; }
    h1 { color: #f1f5f9; font-size: 28px; }
    h2 { color: #94a3b8; border-bottom: 2px solid #334155; padding-bottom: 10px; margin-top: 35px; font-size: 19px; }
    .summary { display: flex; gap: 18px; margin: 22px 0; flex-wrap: wrap; }
    .card {
        background: linear-gradient(145deg, #1e293b, #243147); padding: 20px 28px;
        border-radius: 14px; flex: 1; min-width: 180px; text-align: center;
        box-shadow: 0 4px 16px rgba(0,0,0,0.3); border: 1px solid #334155;
    }
    .card .number { font-size: 34px; font-weight: bold; color: #38bdf8; }
    .card.alert .number { color: #f87171; }
    .card.ok .number { color: #4ade80; }
    table { width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 12px; overflow: hidden; box-shadow: 0 4px 16px rgba(0,0,0,0.2); margin-bottom: 15px; }
    th { background: #273449; padding: 12px; text-align: right; font-size: 13px; color: #94a3b8; }
    td { padding: 12px; border-top: 1px solid #334155; font-size: 13px; }
    tr:hover td { background: #27334a; }
    .badge { padding: 4px 12px; border-radius: 20px; font-size: 11.5px; font-weight: 600; color: white; display: inline-block; }
    .tool-box { background: #1e293b; border-radius: 14px; padding: 26px; margin-top: 18px; border: 1px solid #334155; }
    input[type=text] {
        background: #0f172a; border: 1px solid #334155; color: #e2e8f0;
        padding: 10px 14px; border-radius: 8px; width: 100%; font-size: 14px; margin-top: 6px;
    }
    label { color: #94a3b8; font-size: 13px; }
    button {
        background: linear-gradient(135deg, #38bdf8, #0ea5e9); color: white; border: none;
        padding: 12px 26px; border-radius: 8px; font-size: 14px; font-weight: 600;
        cursor: pointer; margin-top: 16px;
    }
    .result-box { margin-top: 20px; padding: 18px; border-radius: 12px; }
    .result-cracked { background: rgba(248,113,113,0.1); border: 1px solid #f87171; }
    .result-safe { background: rgba(74,222,128,0.1); border: 1px solid #4ade80; }
    .mono { font-family: 'Consolas', monospace; word-break: break-all; font-size: 12px; color: #94a3b8; }
    .info-box { background: #1e293b; border-right: 3px solid #0369a1; padding: 14px 18px; border-radius: 8px; margin: 12px 0; font-size: 13.5px; color: #cbd5e1; }
</style>
"""

NAV = """
<nav>
    <div class="logo">🎯 CryptoRadar</div>
    <div class="links">
        <a href="/">الرئيسية</a>
        <a href="/inventory">الجرد</a>
        <a href="/weaknesses">الضعف الحالي</a>
        <a href="/quantum">الخطر الكمي</a>
        <a href="/migration">الهجرة</a>
        <a href="/radar">الرادار</a>
        <a href="/cracker">🔓 فك RSA</a>
        <a href="/lab">🧪 المختبر</a>
        <a href="/remediation">🛠️ الترقيع التلقائي</a>
        <a href="/full-analysis">📊 التحليل الشامل</a>
        
        
    </div>
</nav>
"""


def load_json(filename):
    path = os.path.join(DATA_DIR, filename)
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def severity_color(severity: str) -> str:
    if "حرجة" in severity:
        return "#dc2626"
    if "عالية" in severity:
        return "#ea580c"
    if "متوسطة" in severity:
        return "#ca8a04"
    return "#16a34a"


def page_wrapper(title: str, content: str) -> str:
    return f"""
    <html dir="rtl" lang="ar"><head><meta charset="UTF-8"><title>{title} - CryptoRadar</title>{BASE_STYLE}</head>
    <body>{NAV}<div class="container">{content}</div></body></html>
    """


# ============ صفحة 1: الرئيسية ============
@app.get("/", response_class=HTMLResponse)
def dashboard():
    cbom = load_json("cbom_output.json") or []
    radar_data = load_json("radar_output.json") or {"asset_radar": [], "migration_radar": []}
    migration_radar = radar_data.get("migration_radar", [])
    critical_count = sum(1 for r in migration_radar if "حرجة" in r.get("severity", ""))

    content = f"""
    <h1>لوحة التحكم الرئيسية</h1>
    <div class="summary">
        <div class="card"><div class="number">{len(cbom)}</div><div>أصول RSA مكتشفة</div></div>
        <div class="card alert"><div class="number">{critical_count}</div><div>عيوب هجرة حرجة</div></div>
        <div class="card"><div class="number">{len(migration_radar)}</div><div>إجمالي عيوب الهجرة</div></div>
        <div class="card ok"><div class="number">7</div><div>هجمات RSA منفّذة</div></div>
        <div class="card ok"><div class="number">8</div><div>كاشفات هجرة تلقائية</div></div>
    </div>
    <div class="info-box">
        منصة CryptoRadar تكتشف استخدامات RSA، تثبت قابلية كسر المفاتيح الضعيفة، تقيّم الخطر الكمي المستقبلي،
        وتتحقق من سلامة الهجرة إلى التشفير ما بعد الكمي (ML-KEM / ML-DSA).
    </div>
    """
    return page_wrapper("الرئيسية", content)


# ============ صفحة 2: الجرد ============
@app.get("/inventory", response_class=HTMLResponse)
def inventory():
    cbom = load_json("cbom_output.json") or []

    rows = ""
    for a in cbom:
        rows += f"""<tr>
            <td>{a.get('asset_id', 'N/A')}</td><td>{a.get('type', 'N/A')}</td>
            <td>{a.get('algorithm', a.get('algorithm_declared', 'N/A'))}</td>
            <td>{a.get('key_size', 'N/A')}</td><td>{a.get('usage_type', 'N/A')}</td>
            <td>{a.get('source', 'N/A')}</td></tr>"""

    content = f"""
    <h1>📋 صفحة الجرد (CBOM)</h1>
    <p style="color:#94a3b8">كل الأصول التشفيرية المكتشفة عبر وحدة M1، بتنسيق متوافق مع معيار CycloneDX 1.6.</p>
    <table><tr><th>المعرف</th><th>النوع</th><th>الخوارزمية</th><th>حجم المفتاح</th><th>الاستخدام</th><th>المصدر</th></tr>{rows}</table>
    """
    return page_wrapper("الجرد", content)


# ============ صفحة 3: الضعف الحالي ============
@app.get("/weaknesses", response_class=HTMLResponse)
def weaknesses():
    attacks_info = [
        ("Direct Factorization", "تفكيك N مباشرة", "L2", "0.0015s", "مفاتيح صغيرة (<64 بت)"),
        ("Fermat Factorization", "أوليات متقاربة", "L2", "0.000018s", "p و q قريبان من بعض"),
        ("Common Factor / Batch GCD", "GCD بين مفاتيح متعددة", "L2", "<1s لـ2000 مفتاح", "مفاتيح تتشارك عدد أولي"),
        ("Wiener Attack", "كسور مستمرة", "L2", "0.035s", "مفتاح خاص d صغير"),
        ("Timing Attack", "قياس زمن التنفيذ", "L1", "تراكمي", "تنفيذ غير Constant-Time"),
        ("Håstad Broadcast", "نظرية الباقي الصيني", "L2", "0.00033s", "e صغير + نفس الرسالة لعدة مستلمين"),
        ("Padding Oracle", "تسريب معلومات عبر الاستجابة", "L1", "تراكمي", "معاملة أخطاء padding بشكل مختلف"),
    ]

    rows = ""
    for name, method, level, time_, condition in attacks_info:
        rows += f"""<tr><td>{name}</td><td>{method}</td><td>{level}</td><td>{time_}</td><td>{condition}</td></tr>"""

    content = f"""
    <h1>🔓 صفحة الضعف الحالي</h1>
    <p style="color:#94a3b8">7 هجمات RSA حقيقية منفّذة ومختبرة داخل مختبر معزول (وحدة M2).</p>
    <table><tr><th>الهجمة</th><th>الطريقة</th><th>مستوى الإثبات</th><th>الوقت المُقاس</th><th>شرط النجاح</th></tr>{rows}</table>
    <div class="info-box">جميع الهجمات نُفّذت على مفاتيح اصطناعية مولّدة داخليًا فقط، وفق المبدأ الأخلاقي للمشروع.</div>
    """
    return page_wrapper("الضعف الحالي", content)


# ============ صفحة 4: الخطر الكمي ============
@app.get("/quantum", response_class=HTMLResponse)
def quantum():
    quantum_data = load_json("quantum_assessment.json") or []

    rows = ""
    for q in quantum_data:
        scenarios = q.get("scenarios", {})
        exposed_any = any(s.get("exposed") for s in scenarios.values())
        status = "⚠️ معرّض" if exposed_any else "✅ آمن"
        rows += f"""<tr><td>{q.get('asset_id', 'N/A')}</td><td>{q.get('usage_type', 'N/A')}</td>
            <td>{q.get('X_secrecy_lifetime', 'N/A')} سنة</td><td>{q.get('Y_migration_time', 'N/A')} سنة</td>
            <td>{q.get('overall_severity', 'N/A')}</td><td>{status}</td></tr>"""

    content = f"""
    <h1>⚛️ صفحة الخطر الكمي</h1>
    <p style="color:#94a3b8">تقييم التعرض الكمي المستقبلي حسب معادلة Mosca (X + Y > Z)، وحدة M3.</p>
    <table><tr><th>المعرف</th><th>الاستخدام</th><th>X (عمر السرية)</th><th>Y (مدة الهجرة)</th><th>الخطورة</th><th>الحالة</th></tr>{rows}</table>
    """
    return page_wrapper("الخطر الكمي", content)


# ============ صفحة 5: الهجرة ============
@app.get("/migration", response_class=HTMLResponse)
def migration():
    defects_info = [
        ("Downgrade", "النظام يقبل RSA بعد الهجرة", "حرجة"),
        ("غياب KDF", "استخدام السر المشترك مباشرة بدون اشتقاق", "عالية"),
        ("دمج هجين ناقص", "ML-KEM مُتجاهَل فعليًا بالحساب النهائي", "حرجة"),
        ("دمج بلا ربط", "السر غير مربوط بنص المصافحة", "عالية"),
        ("تجاوز الحجم", "توقيع ML-DSA يتجاوز حدود البنية التحتية", "متوسطة-عالية"),
        ("خلط الخوارزميات", "قبول RS256 بعد الهجرة لـML-DSA", "حرجة"),
        ("عدم التحقق من الصيغة", "قبول مفاتيح/تواقيع بأي حجم", "عالية"),
        ("فشل التحقق", "دالة verify() لا تتحقق فعليًا", "حرجة"),
    ]

    rows = ""
    for name, desc, severity in defects_info:
        color = severity_color(severity)
        rows += f"""<tr><td>{name}</td><td>{desc}</td>
            <td><span class="badge" style="background:{color}">{severity}</span></td></tr>"""

    content = f"""
    <h1>🔄 صفحة الهجرة</h1>
    <p style="color:#94a3b8">8 كاشفات أمان تلقائية تغطي كل عيوب الهجرة لـML-KEM/ML-DSA (وحدة M4).</p>
    <table><tr><th>نوع العيب</th><th>الوصف</th><th>الخطورة</th></tr>{rows}</table>
    """
    return page_wrapper("الهجرة", content)


# ============ صفحة 6: الرادار ============
@app.get("/radar", response_class=HTMLResponse)
def radar():
    radar_data = load_json("radar_output.json") or {"asset_radar": [], "migration_radar": []}
    asset_radar = radar_data.get("asset_radar", [])
    migration_radar = radar_data.get("migration_radar", [])

    asset_rows = "".join(f"""<tr><td>{a['asset_id']}</td><td>{a['asset_type']}</td>
        <td><span class="badge" style="background:{severity_color(a['severity'])}">{a['severity']}</span></td>
        <td>{a['recommended_action']}</td></tr>""" for a in asset_radar)

    migration_rows = "".join(f"""<tr><td>{m['migration_id']}</td><td>{m['defect_type']}</td>
        <td><span class="badge" style="background:{severity_color(m['severity'])}">{m['severity']}</span></td>
        <td>{'✅' if m['security_pass'] else '❌'}</td></tr>""" for m in migration_radar)

    content = f"""
    <h1>🎯 صفحة الرادار</h1>
    <h2>رادار الأصول</h2>
    <table><tr><th>المعرف</th><th>النوع</th><th>الخطورة</th><th>الإجراء</th></tr>{asset_rows}</table>
    <h2>رادار عيوب الهجرة</h2>
    <table><tr><th>معرف الهجرة</th><th>العيب</th><th>الخطورة</th><th>آمن؟</th></tr>{migration_rows}</table>
    """
    return page_wrapper("الرادار", content)


# ============ صفحة 7: أداة فك RSA ============
@app.get("/cracker", response_class=HTMLResponse)
def cracker_page():
    content = """
    <h1>🔓 أداة فك أي مفتاح RSA</h1>
    <p style="color:#94a3b8">أدخل N وe، وستحاول الأداة كسر المفتاح تلقائيًا بكل الهجمات المتاحة.</p>
    <div class="tool-box">
        <form action="/cracker/result" method="post">
            <label>N (المعامل العام):</label>
            <input type="text" name="n" placeholder="مثال: 1947340427" required><br><br>
            <label>e (الأس العام):</label>
            <input type="text" name="e" value="65537" required><br><br>
            <label>N2 (اختياري):</label>
            <input type="text" name="n2" placeholder="لفحص Common Factor"><br>
            <button type="submit">🔓 ابدأ الهجوم</button>
        </form>
    </div>
    """
    return page_wrapper("أداة فك RSA", content)


@app.post("/cracker/result", response_class=HTMLResponse)
def cracker_result(n: str = Form(...), e: str = Form("65537"), n2: str = Form("")):
    try:
        n_int = int(n)
        e_int = int(e)
        n2_int = int(n2) if n2.strip() else None
        report = crack_rsa_key(n_int, e=e_int, second_n=n2_int)

        attempts_html = "".join(f"""<div style="margin:8px 0;padding:10px;background:#0f172a;border-radius:8px">
            <strong>{a.get('attack', 'N/A')}</strong>: {'✅ نجحت' if a.get('success') else ('⏭️ لم تُجرّب' if not a.get('attempted') else '❌ فشلت')}
            </div>""" for a in report["attempts"])

        if report["cracked"]:
            result_box = f"""<div class="result-box result-cracked">
                <h2 style="margin-top:0;border:none;color:#f87171">🔓 تم كسر المفتاح!</h2>
                <p>الهجمة: <strong>{report['winning_attack']}</strong></p>
                <p class="mono">p = {report['p']}</p><p class="mono">q = {report['q']}</p>
                <p class="mono">d = {report['d']}</p></div>"""
        else:
            result_box = f"""<div class="result-box result-safe">
                <h2 style="margin-top:0;border:none;color:#4ade80">🔒 المفتاح آمن</h2>
                <p>{report.get('conclusion', '')}</p></div>"""

        content = f"""
        <h1>نتيجة فحص المفتاح</h1>
        <p class="mono">N = {n_int} ({report['n_bits']} بت)</p>
        {result_box}<h2>تفاصيل المحاولات</h2>{attempts_html}
        <br><a href="/cracker"><button>🔁 فحص آخر</button></a>
        """
        return page_wrapper("نتيجة الفحص", content)
    except Exception as ex:
        return page_wrapper("خطأ", f"<h1>خطأ</h1><p>{ex}</p><a href='/cracker'><button>رجوع</button></a>")












@app.get("/lab", response_class=HTMLResponse)
def lab_page():
    attacks = [
        ("Direct Factorization", "small_key_attack.py", "تفكيك N مباشرة"),
        ("Fermat Factorization", "fermat_attack.py", "أوليات متقاربة"),
        ("Common Factor / Batch GCD", "batch_gcd.py", "مفاتيح متعددة متشاركة"),
        ("Wiener Attack", "wiener_attack.py", "مفتاح خاص صغير"),
        ("Timing Attack", "timing_attack.py", "قناة جانبية زمنية"),
        ("Håstad Broadcast", "hastad_attack.py", "بدون مفتاح خاص"),
        ("Padding Oracle", "padding_oracle_attack.py", "تسريب عبر الاستجابة"),
        ("Bit-Density Anomaly", "sparse_modulus_detector.py", "شذوذ إحصائي"),
        ("JWT Algorithm Confusion", "jwt_confusion_attack.py", "تصعيد صلاحيات"),
        ("Replay Attack", "replay_attack.py", "إعادة استخدام توقيع"),
        ("Shor Statevector Simulator (IQFT)", "shor_quantum_sim.py", "محاكاة دوائر كمومية واستخراج الدورة عبر IQFT والكسور المستمرة"),
        ("Signing Infrastructure Key Misuse", "signing_misuse_lab.py", "إساءة استخدام بنية التوقيع وتجاوز التفويض وحمايتها بـ Domain Binding"),
    ]
    rows = "".join(f"<tr><td>{i+1}</td><td>{name}</td><td class='mono'>{f}</td><td>{desc}</td></tr>"
                    for i, (name, f, desc) in enumerate(attacks))
    content = f"""
    <h1>🧪 المختبر - كل هجمات M2</h1>
    <p style="color:#94a3b8">مختبر معزول بالكامل: كل المفاتيح اصطناعية، لا اختبار لأنظمة حقيقية بدون إذن.</p>
    <table><tr><th>#</th><th>الهجمة</th><th>الملف</th><th>المبدأ</th></tr>{rows}</table>
    <div class="info-box">كل هجمة قابلة للتشغيل المباشر عبر: python3 m2_prove/&lt;الملف&gt;</div>
    """
    return page_wrapper("المختبر", content)


@app.get("/remediation", response_class=HTMLResponse)
def remediation_page():
    content = """
    <h1>🛠️ M7: محرك الترقيع والتصليح التلقائي (Auto-Remediation)</h1>
    <p style="color:#94a3b8">تحويل الكود المعرض للمخاطر إلى خوارزميات مقاومة للكم تلقائياً دون تعطيل الخدمات.</p>
    
    <div class="info-box">
        <h3>🚀 التوافق المعياري:</h3>
        <ul>
            <li><strong>FIPS 203:</strong> ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism)</li>
            <li><strong>FIPS 204:</strong> ML-DSA (Module-Lattice-Based Digital Signature Algorithm)</li>
            <li><strong>CNSA 2.0:</strong> مطابقة الجدول الزمني لوكالة الأمن القومي الأمريكية (NSA)</li>
        </ul>
    </div>
    
    <table>
        <tr><th>المكون الحالي</th><th>الحالة</th><th>الإجراء التلقائي الموصى به</th></tr>
        <tr><td>SSH Host Keys (RSA-2048)</td><td><span style="color:#ef4444">حرج</span></td><td>استبدال فورية بـ ML-DSA-65 / Ed25519 Hybrid</td></tr>
        <tr><td>JWT Signing Algorithm</td><td><span style="color:#f59e0b">متوسط</span></td><td>تغيير الـ Header إلى ES256 + ML-DSA Validation</td></tr>
        <tr><td>TLS Certificates</td><td><span style="color:#ef4444">حرج</span></td><td>إصدار شهادات dual-signature (RSA + Kyber768)</td></tr>
    </table>
    """
    return page_wrapper("الترقيع التلقائي", content)


@app.get("/full-analysis", response_class=HTMLResponse)
def full_analysis_page():
    content = """
    <h1>📊 CryptoRadar: التحليل الشامل والعميق للمشروع (M1 - M7)</h1>
    <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 15px; margin-top: 20px;">
        <div class="info-box">
            <h3>🔍 M1: CBOM & AST Engine</h3>
            <p>مسح الكود عبر شجرة AST وإنتاج ملف CycloneDX 1.6 رسمي.</p>
        </div>
        <div class="info-box">
            <h3>🧪 M2: Attack Proof Lab</h3>
            <p>10 هجمات تفاعلية رياضية (Wiener, Håstad, Fermat, Padding Oracle).</p>
        </div>
        <div class="info-box">
            <h3>⚛️ M3: Quantum Risk (Mosca)</h3>
            <p>حساب مؤشر QVI وفق معيار NSA CNSA 2.0 والجدول الزمني لـ 2035.</p>
        </div>
        <div class="info-box">
            <h3>🛡️ M4: Hybrid PQC Verification</h3>
            <p>فحص مطابقة NIST FIPS 203/204 واكتشاف ثغرات الاسقاط (Downgrade).</p>
        </div>
        <div class="info-box">
            <h3>🎯 M5: Executive Radar</h3>
            <p>مصفوفة خطورة CVSS v4.0 ودراسة حالة حادثة Binance الواقعية.</p>
        </div>
        <div class="info-box">
            <h3>🛠️ M7: AST Auto-Remediation</h3>
            <p>ترقيع الكود تلقائياً واستبدال استدعاءات RSA بـ ML-KEM wrappers.</p>
        </div>
    </div>
    """
    return page_wrapper("التحليل الشامل", content)


@app.get("/api/cbom")
def api_cbom():
    return load_json("cbom_output.json") or []


@app.get("/api/radar")
def api_radar():
    return load_json("radar_output.json") or {}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
PYEOFcat > m6_ui/app.py << 'PYEOF'
"""
M6 - الواجهة الكاملة (7 صفحات)
لوحة تحكم شاملة تعرض كل نتائج CryptoRadar
"""

from fastapi import FastAPI, Form
from fastapi.responses import HTMLResponse
import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "m2_prove"))
from attack_orchestrator import crack_rsa_key

app = FastAPI(title="CryptoRadar Dashboard")

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")

BASE_STYLE = """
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
        border-bottom: 1px solid #334155; position: sticky; top: 0; z-index: 10; flex-wrap: wrap;
    }
    nav .logo { font-size: 20px; font-weight: bold; color: #38bdf8; }
    nav .links a { color: #94a3b8; text-decoration: none; margin-right: 16px; font-size: 13.5px; transition: color 0.2s; }
    nav .links a:hover { color: #38bdf8; }
    .container { padding: 35px; max-width: 1300px; margin: 0 auto; }
    h1 { color: #f1f5f9; font-size: 28px; }
    h2 { color: #94a3b8; border-bottom: 2px solid #334155; padding-bottom: 10px; margin-top: 35px; font-size: 19px; }
    .summary { display: flex; gap: 18px; margin: 22px 0; flex-wrap: wrap; }
    .card {
        background: linear-gradient(145deg, #1e293b, #243147); padding: 20px 28px;
        border-radius: 14px; flex: 1; min-width: 180px; text-align: center;
        box-shadow: 0 4px 16px rgba(0,0,0,0.3); border: 1px solid #334155;
    }
    .card .number { font-size: 34px; font-weight: bold; color: #38bdf8; }
    .card.alert .number { color: #f87171; }
    .card.ok .number { color: #4ade80; }
    table { width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 12px; overflow: hidden; box-shadow: 0 4px 16px rgba(0,0,0,0.2); margin-bottom: 15px; }
    th { background: #273449; padding: 12px; text-align: right; font-size: 13px; color: #94a3b8; }
    td { padding: 12px; border-top: 1px solid #334155; font-size: 13px; }
    tr:hover td { background: #27334a; }
    .badge { padding: 4px 12px; border-radius: 20px; font-size: 11.5px; font-weight: 600; color: white; display: inline-block; }
    .tool-box { background: #1e293b; border-radius: 14px; padding: 26px; margin-top: 18px; border: 1px solid #334155; }
    input[type=text] {
        background: #0f172a; border: 1px solid #334155; color: #e2e8f0;
        padding: 10px 14px; border-radius: 8px; width: 100%; font-size: 14px; margin-top: 6px;
    }
    label { color: #94a3b8; font-size: 13px; }
    button {
        background: linear-gradient(135deg, #38bdf8, #0ea5e9); color: white; border: none;
        padding: 12px 26px; border-radius: 8px; font-size: 14px; font-weight: 600;
        cursor: pointer; margin-top: 16px;
    }
    .result-box { margin-top: 20px; padding: 18px; border-radius: 12px; }
    .result-cracked { background: rgba(248,113,113,0.1); border: 1px solid #f87171; }
    .result-safe { background: rgba(74,222,128,0.1); border: 1px solid #4ade80; }
    .mono { font-family: 'Consolas', monospace; word-break: break-all; font-size: 12px; color: #94a3b8; }
    .info-box { background: #1e293b; border-right: 3px solid #0369a1; padding: 14px 18px; border-radius: 8px; margin: 12px 0; font-size: 13.5px; color: #cbd5e1; }
</style>
"""

NAV = """
<nav>
    <div class="logo">🎯 CryptoRadar</div>
    <div class="links">
        <a href="/">الرئيسية</a>
        <a href="/inventory">الجرد</a>
        <a href="/weaknesses">الضعف الحالي</a>
        <a href="/quantum">الخطر الكمي</a>
        <a href="/migration">الهجرة</a>
        <a href="/radar">الرادار</a>
        <a href="/cracker">🔓 فك RSA</a>
        
        
    </div>
</nav>
"""


def load_json(filename):
    path = os.path.join(DATA_DIR, filename)
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def severity_color(severity: str) -> str:
    if "حرجة" in severity:
        return "#dc2626"
    if "عالية" in severity:
        return "#ea580c"
    if "متوسطة" in severity:
        return "#ca8a04"
    return "#16a34a"


def page_wrapper(title: str, content: str) -> str:
    return f"""
    <html dir="rtl" lang="ar"><head><meta charset="UTF-8"><title>{title} - CryptoRadar</title>{BASE_STYLE}</head>
    <body>{NAV}<div class="container">{content}</div></body></html>
    """


# ============ صفحة 1: الرئيسية ============
@app.get("/", response_class=HTMLResponse)
def dashboard():
    cbom = load_json("cbom_output.json") or []
    radar_data = load_json("radar_output.json") or {"asset_radar": [], "migration_radar": []}
    migration_radar = radar_data.get("migration_radar", [])
    critical_count = sum(1 for r in migration_radar if "حرجة" in r.get("severity", ""))

    content = f"""
    <h1>لوحة التحكم الرئيسية</h1>
    <div class="summary">
        <div class="card"><div class="number">{len(cbom)}</div><div>أصول RSA مكتشفة</div></div>
        <div class="card alert"><div class="number">{critical_count}</div><div>عيوب هجرة حرجة</div></div>
        <div class="card"><div class="number">{len(migration_radar)}</div><div>إجمالي عيوب الهجرة</div></div>
        <div class="card ok"><div class="number">7</div><div>هجمات RSA منفّذة</div></div>
        <div class="card ok"><div class="number">8</div><div>كاشفات هجرة تلقائية</div></div>
    </div>
    <div class="info-box">
        منصة CryptoRadar تكتشف استخدامات RSA، تثبت قابلية كسر المفاتيح الضعيفة، تقيّم الخطر الكمي المستقبلي،
        وتتحقق من سلامة الهجرة إلى التشفير ما بعد الكمي (ML-KEM / ML-DSA).
    </div>
    """
    return page_wrapper("الرئيسية", content)


# ============ صفحة 2: الجرد ============
@app.get("/inventory", response_class=HTMLResponse)
def inventory():
    cbom = load_json("cbom_output.json") or []

    rows = ""
    for a in cbom:
        rows += f"""<tr>
            <td>{a.get('asset_id', 'N/A')}</td><td>{a.get('type', 'N/A')}</td>
            <td>{a.get('algorithm', a.get('algorithm_declared', 'N/A'))}</td>
            <td>{a.get('key_size', 'N/A')}</td><td>{a.get('usage_type', 'N/A')}</td>
            <td>{a.get('source', 'N/A')}</td></tr>"""

    content = f"""
    <h1>📋 صفحة الجرد (CBOM)</h1>
    <p style="color:#94a3b8">كل الأصول التشفيرية المكتشفة عبر وحدة M1، بتنسيق متوافق مع معيار CycloneDX 1.6.</p>
    <table><tr><th>المعرف</th><th>النوع</th><th>الخوارزمية</th><th>حجم المفتاح</th><th>الاستخدام</th><th>المصدر</th></tr>{rows}</table>
    """
    return page_wrapper("الجرد", content)


# ============ صفحة 3: الضعف الحالي ============
@app.get("/weaknesses", response_class=HTMLResponse)
def weaknesses():
    attacks_info = [
        ("Direct Factorization", "تفكيك N مباشرة", "L2", "0.0015s", "مفاتيح صغيرة (<64 بت)"),
        ("Fermat Factorization", "أوليات متقاربة", "L2", "0.000018s", "p و q قريبان من بعض"),
        ("Common Factor / Batch GCD", "GCD بين مفاتيح متعددة", "L2", "<1s لـ2000 مفتاح", "مفاتيح تتشارك عدد أولي"),
        ("Wiener Attack", "كسور مستمرة", "L2", "0.035s", "مفتاح خاص d صغير"),
        ("Timing Attack", "قياس زمن التنفيذ", "L1", "تراكمي", "تنفيذ غير Constant-Time"),
        ("Håstad Broadcast", "نظرية الباقي الصيني", "L2", "0.00033s", "e صغير + نفس الرسالة لعدة مستلمين"),
        ("Padding Oracle", "تسريب معلومات عبر الاستجابة", "L1", "تراكمي", "معاملة أخطاء padding بشكل مختلف"),
    ]

    rows = ""
    for name, method, level, time_, condition in attacks_info:
        rows += f"""<tr><td>{name}</td><td>{method}</td><td>{level}</td><td>{time_}</td><td>{condition}</td></tr>"""

    content = f"""
    <h1>🔓 صفحة الضعف الحالي</h1>
    <p style="color:#94a3b8">7 هجمات RSA حقيقية منفّذة ومختبرة داخل مختبر معزول (وحدة M2).</p>
    <table><tr><th>الهجمة</th><th>الطريقة</th><th>مستوى الإثبات</th><th>الوقت المُقاس</th><th>شرط النجاح</th></tr>{rows}</table>
    <div class="info-box">جميع الهجمات نُفّذت على مفاتيح اصطناعية مولّدة داخليًا فقط، وفق المبدأ الأخلاقي للمشروع.</div>
    """
    return page_wrapper("الضعف الحالي", content)


# ============ صفحة 4: الخطر الكمي ============
@app.get("/quantum", response_class=HTMLResponse)
def quantum():
    quantum_data = load_json("quantum_assessment.json") or []

    rows = ""
    for q in quantum_data:
        scenarios = q.get("scenarios", {})
        exposed_any = any(s.get("exposed") for s in scenarios.values())
        status = "⚠️ معرّض" if exposed_any else "✅ آمن"
        rows += f"""<tr><td>{q.get('asset_id', 'N/A')}</td><td>{q.get('usage_type', 'N/A')}</td>
            <td>{q.get('X_secrecy_lifetime', 'N/A')} سنة</td><td>{q.get('Y_migration_time', 'N/A')} سنة</td>
            <td>{q.get('overall_severity', 'N/A')}</td><td>{status}</td></tr>"""

    content = f"""
    <h1>⚛️ صفحة الخطر الكمي</h1>
    <p style="color:#94a3b8">تقييم التعرض الكمي المستقبلي حسب معادلة Mosca (X + Y > Z)، وحدة M3.</p>
    <table><tr><th>المعرف</th><th>الاستخدام</th><th>X (عمر السرية)</th><th>Y (مدة الهجرة)</th><th>الخطورة</th><th>الحالة</th></tr>{rows}</table>
    """
    return page_wrapper("الخطر الكمي", content)


# ============ صفحة 5: الهجرة ============
@app.get("/migration", response_class=HTMLResponse)
def migration():
    defects_info = [
        ("Downgrade", "النظام يقبل RSA بعد الهجرة", "حرجة"),
        ("غياب KDF", "استخدام السر المشترك مباشرة بدون اشتقاق", "عالية"),
        ("دمج هجين ناقص", "ML-KEM مُتجاهَل فعليًا بالحساب النهائي", "حرجة"),
        ("دمج بلا ربط", "السر غير مربوط بنص المصافحة", "عالية"),
        ("تجاوز الحجم", "توقيع ML-DSA يتجاوز حدود البنية التحتية", "متوسطة-عالية"),
        ("خلط الخوارزميات", "قبول RS256 بعد الهجرة لـML-DSA", "حرجة"),
        ("عدم التحقق من الصيغة", "قبول مفاتيح/تواقيع بأي حجم", "عالية"),
        ("فشل التحقق", "دالة verify() لا تتحقق فعليًا", "حرجة"),
    ]

    rows = ""
    for name, desc, severity in defects_info:
        color = severity_color(severity)
        rows += f"""<tr><td>{name}</td><td>{desc}</td>
            <td><span class="badge" style="background:{color}">{severity}</span></td></tr>"""

    content = f"""
    <h1>🔄 صفحة الهجرة</h1>
    <p style="color:#94a3b8">8 كاشفات أمان تلقائية تغطي كل عيوب الهجرة لـML-KEM/ML-DSA (وحدة M4).</p>
    <table><tr><th>نوع العيب</th><th>الوصف</th><th>الخطورة</th></tr>{rows}</table>
    """
    return page_wrapper("الهجرة", content)


# ============ صفحة 6: الرادار ============
@app.get("/radar", response_class=HTMLResponse)
def radar():
    radar_data = load_json("radar_output.json") or {"asset_radar": [], "migration_radar": []}
    asset_radar = radar_data.get("asset_radar", [])
    migration_radar = radar_data.get("migration_radar", [])

    asset_rows = "".join(f"""<tr><td>{a['asset_id']}</td><td>{a['asset_type']}</td>
        <td><span class="badge" style="background:{severity_color(a['severity'])}">{a['severity']}</span></td>
        <td>{a['recommended_action']}</td></tr>""" for a in asset_radar)

    migration_rows = "".join(f"""<tr><td>{m['migration_id']}</td><td>{m['defect_type']}</td>
        <td><span class="badge" style="background:{severity_color(m['severity'])}">{m['severity']}</span></td>
        <td>{'✅' if m['security_pass'] else '❌'}</td></tr>""" for m in migration_radar)

    content = f"""
    <h1>🎯 صفحة الرادار</h1>
    <h2>رادار الأصول</h2>
    <table><tr><th>المعرف</th><th>النوع</th><th>الخطورة</th><th>الإجراء</th></tr>{asset_rows}</table>
    <h2>رادار عيوب الهجرة</h2>
    <table><tr><th>معرف الهجرة</th><th>العيب</th><th>الخطورة</th><th>آمن؟</th></tr>{migration_rows}</table>
    """
    return page_wrapper("الرادار", content)


# ============ صفحة 7: أداة فك RSA ============
@app.get("/cracker", response_class=HTMLResponse)
def cracker_page():
    content = """
    <h1>🔓 أداة فك أي مفتاح RSA</h1>
    <p style="color:#94a3b8">أدخل N وe، وستحاول الأداة كسر المفتاح تلقائيًا بكل الهجمات المتاحة.</p>
    <div class="tool-box">
        <form action="/cracker/result" method="post">
            <label>N (المعامل العام):</label>
            <input type="text" name="n" placeholder="مثال: 1947340427" required><br><br>
            <label>e (الأس العام):</label>
            <input type="text" name="e" value="65537" required><br><br>
            <label>N2 (اختياري):</label>
            <input type="text" name="n2" placeholder="لفحص Common Factor"><br>
            <button type="submit">🔓 ابدأ الهجوم</button>
        </form>
    </div>
    """
    return page_wrapper("أداة فك RSA", content)


@app.post("/cracker/result", response_class=HTMLResponse)
def cracker_result(n: str = Form(...), e: str = Form("65537"), n2: str = Form("")):
    try:
        n_int = int(n)
        e_int = int(e)
        n2_int = int(n2) if n2.strip() else None
        report = crack_rsa_key(n_int, e=e_int, second_n=n2_int)

        attempts_html = "".join(f"""<div style="margin:8px 0;padding:10px;background:#0f172a;border-radius:8px">
            <strong>{a.get('attack', 'N/A')}</strong>: {'✅ نجحت' if a.get('success') else ('⏭️ لم تُجرّب' if not a.get('attempted') else '❌ فشلت')}
            </div>""" for a in report["attempts"])

        if report["cracked"]:
            result_box = f"""<div class="result-box result-cracked">
                <h2 style="margin-top:0;border:none;color:#f87171">🔓 تم كسر المفتاح!</h2>
                <p>الهجمة: <strong>{report['winning_attack']}</strong></p>
                <p class="mono">p = {report['p']}</p><p class="mono">q = {report['q']}</p>
                <p class="mono">d = {report['d']}</p></div>"""
        else:
            result_box = f"""<div class="result-box result-safe">
                <h2 style="margin-top:0;border:none;color:#4ade80">🔒 المفتاح آمن</h2>
                <p>{report.get('conclusion', '')}</p></div>"""

        content = f"""
        <h1>نتيجة فحص المفتاح</h1>
        <p class="mono">N = {n_int} ({report['n_bits']} بت)</p>
        {result_box}<h2>تفاصيل المحاولات</h2>{attempts_html}
        <br><a href="/cracker"><button>🔁 فحص آخر</button></a>
        """
        return page_wrapper("نتيجة الفحص", content)
    except Exception as ex:
        return page_wrapper("خطأ", f"<h1>خطأ</h1><p>{ex}</p><a href='/cracker'><button>رجوع</button></a>")












@app.get("/remediation", response_class=HTMLResponse)
def remediation_page():
    content = """
    <h1>🛠️ M7: محرك الترقيع والتصليح التلقائي (Auto-Remediation)</h1>
    <p style="color:#94a3b8">تحويل الكود المعرض للمخاطر إلى خوارزميات مقاومة للكم تلقائياً دون تعطيل الخدمات.</p>
    
    <div class="info-box">
        <h3>🚀 التوافق المعياري:</h3>
        <ul>
            <li><strong>FIPS 203:</strong> ML-KEM (Module-Lattice-Based Key-Encapsulation Mechanism)</li>
            <li><strong>FIPS 204:</strong> ML-DSA (Module-Lattice-Based Digital Signature Algorithm)</li>
            <li><strong>CNSA 2.0:</strong> مطابقة الجدول الزمني لوكالة الأمن القومي الأمريكية (NSA)</li>
        </ul>
    </div>
    
    <table>
        <tr><th>المكون الحالي</th><th>الحالة</th><th>الإجراء التلقائي الموصى به</th></tr>
        <tr><td>SSH Host Keys (RSA-2048)</td><td><span style="color:#ef4444">حرج</span></td><td>استبدال فورية بـ ML-DSA-65 / Ed25519 Hybrid</td></tr>
        <tr><td>JWT Signing Algorithm</td><td><span style="color:#f59e0b">متوسط</span></td><td>تغيير الـ Header إلى ES256 + ML-DSA Validation</td></tr>
        <tr><td>TLS Certificates</td><td><span style="color:#ef4444">حرج</span></td><td>إصدار شهادات dual-signature (RSA + Kyber768)</td></tr>
    </table>
    """
    return page_wrapper("الترقيع التلقائي", content)


@app.get("/full-analysis", response_class=HTMLResponse)
def full_analysis_page():
    content = """
    <h1>📊 CryptoRadar: التحليل الشامل والعميق للمشروع (M1 - M7)</h1>
    <div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr)); gap: 15px; margin-top: 20px;">
        <div class="info-box">
            <h3>🔍 M1: CBOM & AST Engine</h3>
            <p>مسح الكود عبر شجرة AST وإنتاج ملف CycloneDX 1.6 رسمي.</p>
        </div>
        <div class="info-box">
            <h3>🧪 M2: Attack Proof Lab</h3>
            <p>10 هجمات تفاعلية رياضية (Wiener, Håstad, Fermat, Padding Oracle).</p>
        </div>
        <div class="info-box">
            <h3>⚛️ M3: Quantum Risk (Mosca)</h3>
            <p>حساب مؤشر QVI وفق معيار NSA CNSA 2.0 والجدول الزمني لـ 2035.</p>
        </div>
        <div class="info-box">
            <h3>🛡️ M4: Hybrid PQC Verification</h3>
            <p>فحص مطابقة NIST FIPS 203/204 واكتشاف ثغرات الاسقاط (Downgrade).</p>
        </div>
        <div class="info-box">
            <h3>🎯 M5: Executive Radar</h3>
            <p>مصفوفة خطورة CVSS v4.0 ودراسة حالة حادثة Binance الواقعية.</p>
        </div>
        <div class="info-box">
            <h3>🛠️ M7: AST Auto-Remediation</h3>
            <p>ترقيع الكود تلقائياً واستبدال استدعاءات RSA بـ ML-KEM wrappers.</p>
        </div>
    </div>
    """
    return page_wrapper("التحليل الشامل", content)


@app.get("/api/cbom")
def api_cbom():
    return load_json("cbom_output.json") or []


@app.get("/api/radar")
def api_radar():
    return load_json("radar_output.json") or {}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
