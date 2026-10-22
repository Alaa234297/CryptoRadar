"""
M6 - الواجهة (نسخة محسّنة)
لوحة تحكم احترافية + صفحة تفاعلية لفك أي مفتاح RSA مباشرة من المتصفح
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
        background: rgba(15, 23, 42, 0.9); backdrop-filter: blur(10px);
        padding: 18px 40px; display: flex; justify-content: space-between; align-items: center;
        border-bottom: 1px solid #334155; position: sticky; top: 0; z-index: 10;
    }
    nav .logo { font-size: 22px; font-weight: bold; color: #38bdf8; }
    nav a { color: #94a3b8; text-decoration: none; margin-right: 24px; font-size: 15px; transition: color 0.2s; }
    nav a:hover { color: #38bdf8; }
    .container { padding: 40px; max-width: 1200px; margin: 0 auto; }
    h1 { color: #f1f5f9; font-size: 32px; }
    h2 { color: #94a3b8; border-bottom: 2px solid #334155; padding-bottom: 10px; margin-top: 45px; font-size: 20px; }
    .summary { display: flex; gap: 20px; margin: 25px 0; flex-wrap: wrap; }
    .card {
        background: linear-gradient(145deg, #1e293b, #243147); padding: 24px 32px;
        border-radius: 16px; flex: 1; min-width: 200px; text-align: center;
        box-shadow: 0 4px 20px rgba(0,0,0,0.3); border: 1px solid #334155;
    }
    .card .number { font-size: 40px; font-weight: bold; color: #38bdf8; }
    .card.alert .number { color: #f87171; }
    .card.ok .number { color: #4ade80; }
    table { width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 14px; overflow: hidden; box-shadow: 0 4px 20px rgba(0,0,0,0.2); }
    th { background: #273449; padding: 14px; text-align: right; font-size: 14px; color: #94a3b8; }
    td { padding: 14px; border-top: 1px solid #334155; font-size: 14px; }
    tr:hover td { background: #27334a; }
    .badge { padding: 5px 14px; border-radius: 20px; font-size: 12.5px; font-weight: 600; color: white; display: inline-block; }
    .tool-box { background: #1e293b; border-radius: 16px; padding: 30px; margin-top: 20px; border: 1px solid #334155; }
    input[type=text], input[type=number] {
        background: #0f172a; border: 1px solid #334155; color: #e2e8f0;
        padding: 12px 16px; border-radius: 10px; width: 100%; font-size: 15px; margin-top: 6px;
    }
    label { color: #94a3b8; font-size: 14px; }
    button {
        background: linear-gradient(135deg, #38bdf8, #0ea5e9); color: white; border: none;
        padding: 14px 30px; border-radius: 10px; font-size: 16px; font-weight: 600;
        cursor: pointer; margin-top: 20px; transition: transform 0.2s;
    }
    button:hover { transform: translateY(-2px); }
    .result-box { margin-top: 25px; padding: 22px; border-radius: 14px; }
    .result-cracked { background: rgba(248,113,113,0.1); border: 1px solid #f87171; }
    .result-safe { background: rgba(74,222,128,0.1); border: 1px solid #4ade80; }
    .mono { font-family: 'Consolas', monospace; word-break: break-all; font-size: 13px; color: #94a3b8; }
</style>
"""

NAV = """
<nav>
    <div class="logo">🎯 CryptoRadar</div>
    <div>
        <a href="/">لوحة التحكم</a>
        <a href="/cracker">🔓 أداة فك RSA</a>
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


@app.get("/", response_class=HTMLResponse)
def dashboard():
    cbom = load_json("cbom_output.json") or []
    radar_data = load_json("radar_output.json") or {"asset_radar": [], "migration_radar": []}
    asset_radar = radar_data.get("asset_radar", [])
    migration_radar = radar_data.get("migration_radar", [])

    critical_count = sum(1 for r in migration_radar if "حرجة" in r.get("severity", ""))
    total_assets = len(cbom)

    asset_rows = "".join(f"""
        <tr>
            <td>{a['asset_id']}</td><td>{a['asset_type']}</td><td>{a['algorithm']}</td>
            <td>{a['usage_type']}</td>
            <td><span class="badge" style="background:{severity_color(a['severity'])}">{a['severity']}</span></td>
            <td>{a['recommended_action']}</td>
        </tr>""" for a in asset_radar)

    migration_rows = "".join(f"""
        <tr>
            <td>{m['migration_id']}</td><td>{m['defect_type']}</td>
            <td><span class="badge" style="background:{severity_color(m['severity'])}">{m['severity']}</span></td>
            <td>{'✅' if m['security_pass'] else '❌'}</td><td>{m['recommended_action']}</td>
        </tr>""" for m in migration_radar)

    return f"""
    <html dir="rtl" lang="ar"><head><meta charset="UTF-8"><title>CryptoRadar</title>{BASE_STYLE}</head>
    <body>{NAV}
    <div class="container">
        <h1>لوحة التحكم</h1>
        <div class="summary">
            <div class="card"><div class="number">{total_assets}</div><div>إجمالي الأصول المكتشفة</div></div>
            <div class="card alert"><div class="number">{critical_count}</div><div>عيوب هجرة حرجة</div></div>
            <div class="card"><div class="number">{len(migration_radar)}</div><div>إجمالي عيوب الهجرة</div></div>
        </div>
        <h2>📋 رادار الأصول التشفيرية</h2>
        <table><tr><th>المعرف</th><th>النوع</th><th>الخوارزمية</th><th>الاستخدام</th><th>الخطورة</th><th>الإجراء</th></tr>{asset_rows}</table>
        <h2>⚠️ رادار عيوب الهجرة</h2>
        <table><tr><th>معرف الهجرة</th><th>نوع العيب</th><th>الخطورة</th><th>آمن؟</th><th>الإصلاح المقترح</th></tr>{migration_rows}</table>
    </div></body></html>
    """


@app.get("/cracker", response_class=HTMLResponse)
def cracker_page():
    return f"""
    <html dir="rtl" lang="ar"><head><meta charset="UTF-8"><title>أداة فك RSA</title>{BASE_STYLE}</head>
    <body>{NAV}
    <div class="container">
        <h1>🔓 أداة فك أي مفتاح RSA</h1>
        <p style="color:#94a3b8">أدخل القيم العامة لمفتاح RSA (N وe)، وستحاول الأداة كسره تلقائيًا بكل الهجمات المتاحة بالمختبر.</p>
        <div class="tool-box">
            <form action="/cracker/result" method="post">
                <label>N (المعامل العام):</label>
                <input type="text" name="n" placeholder="مثال: 1947340427" required>
                <br><br>
                <label>e (الأس العام):</label>
                <input type="text" name="e" value="65537" required>
                <br><br>
                <label>N2 (اختياري - لفحص Common Factor بين مفتاحين):</label>
                <input type="text" name="n2" placeholder="اتركه فارغًا إذا كان لديك مفتاح واحد فقط">
                <br>
                <button type="submit">🔓 ابدأ الهجوم</button>
            </form>
        </div>
    </div></body></html>
    """


@app.post("/cracker/result", response_class=HTMLResponse)
def cracker_result(n: str = Form(...), e: str = Form("65537"), n2: str = Form("")):
    try:
        n_int = int(n)
        e_int = int(e)
        n2_int = int(n2) if n2.strip() else None

        report = crack_rsa_key(n_int, e=e_int, second_n=n2_int)

        attempts_html = "".join(f"""
            <div style="margin:10px 0;padding:12px;background:#0f172a;border-radius:10px">
                <strong>{a.get('attack', 'N/A')}</strong>:
                {'✅ نجحت' if a.get('success') else ('⏭️ لم تُجرّب' if not a.get('attempted') else '❌ فشلت')}
                {f"<br><span style='color:#94a3b8;font-size:13px'>{a.get('reason')}</span>" if a.get('reason') else ''}
                {f"<br><span style='color:#64748b;font-size:12px'>الوقت: {a.get('time_seconds')} ثانية</span>" if a.get('time_seconds') is not None else ''}
            </div>""" for a in report["attempts"])

        if report["cracked"]:
            result_box = f"""
            <div class="result-box result-cracked">
                <h2 style="margin-top:0;border:none;color:#f87171">🔓 تم كسر المفتاح!</h2>
                <p>الهجمة الناجحة: <strong>{report['winning_attack']}</strong></p>
                <p class="mono">p = {report['p']}</p>
                <p class="mono">q = {report['q']}</p>
                <p class="mono">d (المفتاح الخاص) = {report['d']}</p>
            </div>"""
        else:
            result_box = f"""
            <div class="result-box result-safe">
                <h2 style="margin-top:0;border:none;color:#4ade80">🔒 المفتاح آمن</h2>
                <p>{report.get('conclusion', '')}</p>
            </div>"""

        return f"""
        <html dir="rtl" lang="ar"><head><meta charset="UTF-8"><title>نتيجة الفحص</title>{BASE_STYLE}</head>
        <body>{NAV}
        <div class="container">
            <h1>نتيجة فحص المفتاح</h1>
            <p class="mono">N = {n_int} ({report['n_bits']} بت / {report['n_digits']} رقم)</p>
            {result_box}
            <h2>تفاصيل المحاولات</h2>
            {attempts_html}
            <br><a href="/cracker"><button>🔁 فحص مفتاح آخر</button></a>
        </div></body></html>
        """
    except Exception as ex:
        return f"""
        <html dir="rtl" lang="ar"><head><meta charset="UTF-8">{BASE_STYLE}</head>
        <body>{NAV}<div class="container">
        <h1>خطأ</h1><p>تأكد من إدخال أرقام صحيحة. التفاصيل: {ex}</p>
        <a href="/cracker"><button>رجوع</button></a>
        </div></body></html>
        """


@app.get("/api/cbom")
def api_cbom():
    return load_json("cbom_output.json") or []


@app.get("/api/radar")
def api_radar():
    return load_json("radar_output.json") or {}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
