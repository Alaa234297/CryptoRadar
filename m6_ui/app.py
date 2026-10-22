"""
M6 - الواجهة
لوحة ويب تعرض نتائج CryptoRadar: الجرد، الخطر الكمي، والرادار النهائي
"""

from fastapi import FastAPI
from fastapi.responses import HTMLResponse
import json
import os

app = FastAPI(title="CryptoRadar Dashboard")

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")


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

    asset_rows = ""
    for a in asset_radar:
        color = severity_color(a["severity"])
        asset_rows += f"""
        <tr>
            <td>{a['asset_id']}</td>
            <td>{a['asset_type']}</td>
            <td>{a['algorithm']}</td>
            <td>{a['usage_type']}</td>
            <td><span style="background:{color};color:white;padding:4px 10px;border-radius:6px;font-size:13px">{a['severity']}</span></td>
            <td>{a['recommended_action']}</td>
        </tr>"""

    migration_rows = ""
    for m in migration_radar:
        color = severity_color(m["severity"])
        migration_rows += f"""
        <tr>
            <td>{m['migration_id']}</td>
            <td>{m['defect_type']}</td>
            <td><span style="background:{color};color:white;padding:4px 10px;border-radius:6px;font-size:13px">{m['severity']}</span></td>
            <td>{'✅' if m['security_pass'] else '❌'}</td>
            <td>{m['recommended_action']}</td>
        </tr>"""

    html = f"""
    <html dir="rtl" lang="ar">
    <head>
        <meta charset="UTF-8">
        <title>CryptoRadar Dashboard</title>
        <style>
            body {{ font-family: 'Segoe UI', Tahoma, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 30px; }}
            h1 {{ color: #38bdf8; }}
            h2 {{ color: #94a3b8; border-bottom: 2px solid #334155; padding-bottom: 8px; margin-top: 40px; }}
            .summary {{ display: flex; gap: 20px; margin: 20px 0; }}
            .card {{ background: #1e293b; padding: 20px 30px; border-radius: 12px; flex: 1; text-align: center; }}
            .card .number {{ font-size: 36px; font-weight: bold; color: #38bdf8; }}
            .card.alert .number {{ color: #dc2626; }}
            table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 12px; overflow: hidden; }}
            th {{ background: #334155; padding: 12px; text-align: right; }}
            td {{ padding: 12px; border-top: 1px solid #334155; }}
            tr:hover {{ background: #27334a; }}
        </style>
    </head>
    <body>
        <h1>🎯 CryptoRadar — لوحة التحكم</h1>
        <div class="summary">
            <div class="card">
                <div class="number">{total_assets}</div>
                <div>إجمالي الأصول المكتشفة</div>
            </div>
            <div class="card alert">
                <div class="number">{critical_count}</div>
                <div>عيوب هجرة حرجة</div>
            </div>
            <div class="card">
                <div class="number">{len(migration_radar)}</div>
                <div>إجمالي عيوب الهجرة المكتشفة</div>
            </div>
        </div>

        <h2>📋 رادار الأصول التشفيرية</h2>
        <table>
            <tr><th>المعرف</th><th>النوع</th><th>الخوارزمية</th><th>الاستخدام</th><th>الخطورة</th><th>الإجراء الموصى به</th></tr>
            {asset_rows}
        </table>

        <h2>⚠️ رادار عيوب الهجرة</h2>
        <table>
            <tr><th>معرف الهجرة</th><th>نوع العيب</th><th>الخطورة</th><th>آمن؟</th><th>الإصلاح المقترح</th></tr>
            {migration_rows}
        </table>
    </body>
    </html>
    """
    return html


@app.get("/api/cbom")
def api_cbom():
    return load_json("cbom_output.json") or []


@app.get("/api/radar")
def api_radar():
    return load_json("radar_output.json") or {}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
