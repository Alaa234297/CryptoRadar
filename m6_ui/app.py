"""
M6 - الواجهة الكاملة (7 صفحات)
لوحة تحكم شاملة تعرض كل نتائج CryptoRadar
"""

import asyncio
import contextlib
import hashlib
import importlib.util
import inspect
import io
import math
import time
from pathlib import Path
from typing import Any, Dict, List
from fastapi import FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse
from m6_ui.rsa_lab_server import (
    LABS_DIR,
    api_rsa_crack as _lab_api_rsa_crack,
    api_rsa_generate as _lab_api_rsa_generate,
)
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
        <a href="/workstation">🧪 المختبر المتكامل (RSA • 500 • Kali)</a>
        <a href="/remediation">🛠️ الترقيع التلقائي</a>
        <a href="/full-analysis">📊 التحليل الشامل</a>
        <a href="/v2/scanner">🚀 الفحص الدلالي v2</a>
        
        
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


# ============ صفحة 7: المختبر المتكامل (RSA + Live Lab + 500 Attacks + Kali & Wireshark) ============
ATTACK_DOMAINS = [
    ("EXCHANGE_VAULT", "🏦 أصول رقمية ومحافظ مؤسسية", "Critical"),
    ("RSA_CRYPTANALYSIS", "🔐 تحليل وكسر RSA والأسس والعوامل", "High"),
    ("SIDE_CHANNEL_TIMING", "⏱️ القنوات الجانبية والتوقيت", "High"),
    ("TLS_PKI_HANDSHAKE", "🔒 بروتوكولات TLS والشهادات", "High"),
    ("TOKEN_AUTH_SIGNING", "🪪 التواقيع الرقمية وJWT والتفويض", "Medium"),
    ("SUPPLY_CHAIN_CI_CD", "📦 سلاسل الإمداد ومفاتيح البناء", "Critical"),
    ("PQC_QUANTUM_TRANSITION", "⚛️ الانتقال إلى ما بعد الكم (PQC)", "High"),
    ("NETWORK_PACKET_FORENSICS", "📡 تحليل الحزم والشبكات", "Medium"),
    ("CLOUD_KMS_HSM", "🔑 إدارة المفاتيح السحابية KMS وHSM", "Critical"),
    ("SMART_CONTRACT_DEFI", "⛓️ العقود الذكية وبروتوكولات DeFi", "Critical"),
    ("API_GATEWAY_AUTH", "🚪 بوابات API والمصادقة والتفويض", "High"),
    ("MEMORY_CORRUPTION_CRYPTO", "🧠 سلامة الذاكرة في مكتبات التشفير", "High"),
]

ATTACK_TEMPLATES = [
    ("Hot-Wallet Signing Key Compromise Simulation", "محاكاة إساءة استخدام صلاحيات توقيع المحفظة الساخنة عبر سياق غير مقيّد (Domain Mismatch).", "تفعيل Domain Binding وHSM Policy وعتبات سحب صارمة."),
    ("Multi-Sig Approval Bypass & Replay Attempt", "محاولة إعادة بث تفويض توقيع سابق أو تجاوز نصاب الموافقات المتعددة في بيئة اختبار.", "إلزام Nonce وحيد + طابع زمني قصير + تحقق نصاب صارم."),
    ("API Secret & HMAC/RSA Key Entropy Audit", "فحص ضعف العشوائية أو إعادة استخدام مفاتيح واجهات التداول والتحويل في بيئة مختبرية.", "تدوير المفاتيح آلياً وربطها بعناوين IP وقيود صلاحيات."),
    ("Fermat Close-Primes Factorization Probe", "اختبار معامل RSA تكون عوامله الأولية قريبة من الجذر التربيعي لـ N.", "توليد عوامل أولية متباعدة بعشوائية عالية (CSPRNG)."),
    ("Wiener Small-d Continued Fractions Attack", "كشف الأس الخاص الصغير d عبر متتابعات الكسور المستمرة لـ e/N.", "ضمان أن يكون d كبيراً بما يكفي واختيار e مناسب بأمان."),
    ("Pollard p-1 Smooth-Factor Extraction", "تحليل معامل يمتلك عاملاً أولياً يكون p-1 أملس العوامل الأولية الصغيرة.", "استخدام Safe Primes أو فحص نعومة العوامل قبل الاعتماد."),
    ("Side-Channel Timing & Cache Contention", "رصد فروقات الزمن أو التنافس على الكاش أثناء عمليات التشفير والتوقيع.", "تطبيق خوارزميات ثابتة الزمن Constant-Time والتعمية Blinding."),
    ("TLS Downgrade & Weak Cipher Suite Probe", "فحص قبول الخادم لإصدارات بروتوكول قديمة أو خوارزميات تشفير ضعيفة.", "فرض TLS 1.3 وقصر أطقم التشفير على AEAD الحديثة."),
    ("JWT Alg-None & Key Confusion Scenario", "اختبار قبول رمز تحقق دون توقيع سليم أو خلط نوع المفتاح العام بالسرّي.", "التحقق الصارم من الخوارزمية المسموحة وتثبيت نوع المفتاح."),
    ("CI/CD Artifact Signing Key Exposure", "محاكاة مخاطر تسرب مفاتيح توقيع الحزم البرمجية في خطوط البناء الآلية.", "فصل بيئات التوقيع وعزل المفاتيح داخل خزائن مؤمّنة."),
]


def _build_500_attacks() -> List[Dict[str, Any]]:
    items: List[Dict[str, Any]] = []
    for idx in range(1, 501):
        dom_code, dom_ar, base_sev = ATTACK_DOMAINS[(idx - 1) % len(ATTACK_DOMAINS)]
        tpl_title, tpl_desc, tpl_mit = ATTACK_TEMPLATES[(idx - 1) % len(ATTACK_TEMPLATES)]
        sev = "Critical" if idx % 25 == 0 else ("Medium" if idx % 7 == 0 else base_sev)
        items.append({
            "id": idx,
            "code": f"CR-ATK-{idx:03d}",
            "domain": dom_code,
            "domain_ar": dom_ar,
            "severity": sev,
            "title": f"{tpl_title} [Vector #{idx:03d}]",
            "summary": tpl_desc,
            "mitigation": tpl_mit,
            "cvss_sim": round(6.5 + ((idx * 31) % 34) / 10.0, 1),
        })
    return items


ATTACKS_500 = _build_500_attacks()

KALI_TOOLS = [
    {"tool": "nmap", "category": "Recon & TLS/Service Discovery", "desc": "مسح المنافذ والخدمات وتحديد خوارزميات TLS والشهادات.", "cmd": "nmap -sV --script ssl-enum-ciphers -p 443 {target}"},
    {"tool": "openssl", "category": "Cryptographic & X.509 Inspection", "desc": "فحص سلاسل الشهادات، أطوال المفاتيح، واختبار اتصالات TLS.", "cmd": "openssl s_client -connect {target}:443 -showcerts"},
    {"tool": "testssl.sh", "category": "TLS/SSL Vulnerability Audit", "desc": "تدقيق ثغرات TLS وبروتوكولات التشفير والإعدادات الضعيفة.", "cmd": "testssl.sh --severity HIGH {target}:443"},
    {"tool": "sslyze", "category": "SSL/TLS Configuration Scanner", "desc": "فحص دعم TLS 1.2/1.3، OCSP Stapling، والمنحنيات الضعيفة.", "cmd": "sslyze --regular {target}:443"},
    {"tool": "hashcat", "category": "Hash & Key Material Auditing", "desc": "اختبار قوة التجزئة وكلمات المرور والأنماط الضعيفة.", "cmd": "hashcat -m 0 -a 0 hashes.txt wordlist.txt"},
    {"tool": "john", "category": "Credential & Key Audit", "desc": "تدقيق المفاتيح المحمية بكلمات مرور في بيئات الاختبار.", "cmd": "john --wordlist=/usr/share/wordlists/rockyou.txt key_hashes.txt"},
    {"tool": "tshark", "category": "CLI Packet & Crypto Forensics", "desc": "تحليل حركة الشبكة ومصافحات TLS من سطر الأوامر.", "cmd": "tshark -i any -Y 'tls.handshake.type == 1 or tls.handshake.type == 2'"},
    {"tool": "wireshark", "category": "Deep Protocol & Handshake Analysis", "desc": "تشريح الحزم بصرياً لتتبع مصافحات TLS وشهادات الخادم.", "cmd": "wireshark -k -i eth0 -Y 'tls'"},
    {"tool": "sqlmap", "category": "Injection & Data Path Audit", "desc": "فحص نقاط الإدخال المعرضة للحقن في بيئة اختبار مصرح بها.", "cmd": "sqlmap -u 'https://{target}/api/item?id=1' --batch"},
    {"tool": "hydra", "category": "Auth & Session Audit", "desc": "اختبار مقاومة واجهات المصادقة لمحاولات التخمين المحدودة.", "cmd": "hydra -l admin -P pass.txt {target} https-post-form"},
    {"tool": "nikto", "category": "Web Server Misconfiguration Scan", "desc": "رصد الإعدادات الخاطئة وترويسات الأمان المفقودة.", "cmd": "nikto -h https://{target}"},
    {"tool": "gobuster", "category": "Endpoint & Exposure Discovery", "desc": "اكتشاف المسارات ونقاط النهاية المكشوفة على الويب وAPI.", "cmd": "gobuster dir -u https://{target} -w /usr/share/wordlists/dirb/common.txt"},
    {"tool": "feroxbuster", "category": "Recursive Content Discovery", "desc": "استكشاف متكرر لمسارات التطبيقات وملفات التهيئة.", "cmd": "feroxbuster -u https://{target} -q"},
    {"tool": "mitmproxy", "category": "Intercept & TLS/API Inspection", "desc": "اعتراض وتحليل حركة HTTP/HTTPS في بيئة اختبار مصرح بها.", "cmd": "mitmproxy --listen-port 8080"},
    {"tool": "proxychains", "category": "Routing & Chained Lab Access", "desc": "تمرير أدوات الفحص عبر سلسلة بروكسيات داخل شبكات المختبر.", "cmd": "proxychains4 nmap -sT -Pn {target}"},
    {"tool": "aircrack-ng", "category": "Wireless Handshake Audit", "desc": "التقاط وتحليل مصافحات الشبكات اللاسلكية واختبار التشفير.", "cmd": "aircrack-ng -w wordlist.txt capture-01.cap"},
    {"tool": "responder", "category": "Internal Auth Relay Audit", "desc": "رصد طلبات التحقق المحلية داخل الشبكات الداخلية المختبرية.", "cmd": "sudo responder -I eth0 -A"},
    {"tool": "bettercap", "category": "Network & Protocol Lab Framework", "desc": "مراقبة الشبكة وتحليل البروتوكولات في بيئة مختبرية.", "cmd": "sudo bettercap -iface eth0"},
    {"tool": "masscan", "category": "High-Speed Port Sweep", "desc": "مسح سريع للمنافذ لتحديد الأصول والخدمات المكشوفة.", "cmd": "masscan {target}/24 -p443,8443 --rate=1000"},
    {"tool": "curl", "category": "API, Header & TLS Endpoint Probe", "desc": "فحص ترويسات الأمان واستجابات واجهات البرمجة مباشرة.", "cmd": "curl -I -v https://{target}"},
]

WIRESHARK_FILTERS = [
    {"name": "TLS Client Hello & Server Hello", "type": "Display Filter", "filter": "tls.handshake.type == 1 or tls.handshake.type == 2", "purpose": "رصد بداية مصافحة TLS وتحديد إصدار البروتوكول وخوارزميات التشفير."},
    {"name": "TLS Certificate Exchange", "type": "Display Filter", "filter": "tls.handshake.type == 11", "purpose": "التقاط حزم شهادات X.509 المرسلة من الخادم لفحص سلسلة الثقة."},
    {"name": "Weak / Legacy SSL-TLS Versions", "type": "Display Filter", "filter": "ssl.record.version == 0x0300 or tls.record.version == 0x0301 or tls.record.version == 0x0302", "purpose": "كشف الاتصالات التي تستخدم إصدارات SSL/TLS القديمة غير الآمنة."},
    {"name": "TLS Alerts & Handshake Failures", "type": "Display Filter", "filter": "tls.alert_message", "purpose": "تتبع رسائل التنبيه والفشل أثناء المصافحة أو التحقق من الشهادة."},
    {"name": "Unencrypted HTTP Sensitive Auth", "type": "Display Filter", "filter": "http.request and !tls", "purpose": "رصد طلبات HTTP غير المشفرة التي قد تنقل بيانات أو رموز حساسة."},
    {"name": "JWT / Bearer Token in HTTP Headers", "type": "Display Filter", "filter": 'http.authorization contains "Bearer"', "purpose": "تحديد الطلبات التي تحمل رموز Bearer للتحقق من استخدام HTTPS."},
    {"name": "DNS Queries & Anomaly Check", "type": "Display Filter", "filter": "dns.qry.type == 1 or dns.qry.type == 28 or dns.qry.type == 16", "purpose": "مراقبة استعلامات DNS لكشف السلوك غير المعتاد أو التسريب."},
    {"name": "ARP Duplicate IP Alerts", "type": "Display Filter", "filter": "arp.duplicate-address-detected or arp.opcode == 2", "purpose": "رصد تضارب عناوين ARP أو محاولات التسميم في الشبكة المحلية."},
    {"name": "TCP Retransmissions & Latency", "type": "Display Filter", "filter": "tcp.analysis.retransmission or tcp.analysis.zero_window", "purpose": "تشخيص إعادة الإرسال والاختناقات الشبكية أثناء الجلسات."},
    {"name": "Capture Filter: HTTPS & SSH Only", "type": "Capture Filter", "filter": "tcp port 443 or tcp port 22", "purpose": "حصر الالتقاط في منافذ TLS وSSH فقط أثناء التسجيل."},
    {"name": "HTTP/2 & gRPC Traffic Check", "type": "Display Filter", "filter": "http2 or grpc", "purpose": "تتبع حركة HTTP/2 وgRPC بين الخدمات والواجهات البرمجية."},
    {"name": "TLS SNI Hostname Inspection", "type": "Display Filter", "filter": "tls.handshake.extensions_server_name", "purpose": "عرض أسماء النطاقات المطلوبة في امتداد SNI لمصافحات TLS."},
    {"name": "SSH Key Exchange & Banner", "type": "Display Filter", "filter": "ssh", "purpose": "فحص اتصالات SSH وإصدارات البروتوكول وخوارزميات التبادل."},
    {"name": "ICMP Tunneling / Oversized Ping", "type": "Display Filter", "filter": "icmp and data.len > 64", "purpose": "رصد حزم ICMP ذات الحمولة الكبيرة غير المعتادة."},
    {"name": "SYN Flood / Half-Open Connections", "type": "Display Filter", "filter": "tcp.flags.syn == 1 and tcp.flags.ack == 0", "purpose": "مراقبة طلبات SYN الأولية لكشف محاولات الإغراق أو المسح."},
    {"name": "TLS Cipher Suite: RC4 / 3DES / NULL", "type": "Display Filter", "filter": "tls.handshake.ciphersuite == 0x0000 or tls.handshake.ciphersuite == 0x000a", "purpose": "كشف أطقم التشفير الضعيفة أو غير المشفرة في المصافحة."},
    {"name": "Capture Filter: DNS & TLS Ports", "type": "Capture Filter", "filter": "port 53 or port 443", "purpose": "تسجيل حزم DNS وHTTPS فقط لتقليل حجم ملفات الالتقاط."},
    {"name": "mTLS Client Certificate Packets", "type": "Display Filter", "filter": "tls.handshake.type == 13 or tls.handshake.type == 15", "purpose": "رصد طلبات وتحقق شهادات العملاء في اتصالات mTLS."},
]


@app.post("/api/rsa/generate")
async def api_rsa_generate(request: Request):
    return await _lab_api_rsa_generate(request)


@app.post("/api/rsa/crack")
async def api_rsa_crack(request: Request):
    data = await request.json()
    n2_raw = str(data.get("n2", "")).strip()
    if n2_raw:
        try:
            t0 = time.perf_counter()
            n1 = int(str(data.get("n", "")).strip())
            n2 = int(n2_raw)
            e = int(str(data.get("e", "65537")).strip())
            c_raw = str(data.get("c", "")).strip()
            c = int(c_raw) if c_raw else None
            g = math.gcd(n1, n2)
            if 1 < g < n1:
                p, q = sorted((g, n1 // g))
                d = pow(e, -1, (p - 1) * (q - 1))
                pt = "لم يُدخل نص مشفر C"
                if c is not None:
                    mv = pow(c, d, n1)
                    pt = mv.to_bytes((mv.bit_length() + 7) // 8, "big").decode("utf-8", errors="replace")
                el = round((time.perf_counter() - t0) * 1000, 3)
                return JSONResponse({
                    "success": True,
                    "attack": "Common Factor GCD(N1, N2)",
                    "bits": n1.bit_length(),
                    "time_ms": el,
                    "p": str(p),
                    "q": str(q),
                    "d": str(d),
                    "plaintext": pt,
                    "logs": [f"[*] فحص العامل المشترك GCD(N1, N2)...", f"[🔥] تم استخراج العامل المشترك بنجاح خلال {el} ms!"],
                })
        except Exception:
            pass
    return await _lab_api_rsa_crack(request)


@app.post("/api/run-lab/{script_name}")
async def run_lab(script_name: str):
    if Path(script_name).name != script_name or not script_name.endswith(".py"):
        raise HTTPException(status_code=400, detail="اسم ملف غير صالح")
    script_path = LABS_DIR / script_name
    if not script_path.exists():
        raise HTTPException(status_code=404, detail="المختبر غير موجود")

    root_dir = LABS_DIR.parent
    env = {**os.environ, "PYTHONPATH": str(root_dir), "PYTHONUNBUFFERED": "1"}
    try:
        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            str(script_path),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=env,
        )
        stdout_b, stderr_b = await asyncio.wait_for(proc.communicate(), timeout=20.0)
        out = stdout_b.decode("utf-8", errors="replace")
        err = stderr_b.decode("utf-8", errors="replace")
        if err.strip():
            out += "\n[STDERR]\n" + err
    except asyncio.TimeoutError:
        out = f"[TIMEOUT] تجاوز تنفيذ {script_name} مهلة 20 ثانية."
    except Exception as exc:
        out = f"[ERROR] {exc}"

    if not out.strip():
        spec = importlib.util.spec_from_file_location(script_path.stem, str(script_path))
        mod = importlib.util.module_from_spec(spec)
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            spec.loader.exec_module(mod)
            for fn_name in ("main", "run", "run_enterprise_simulation", "demo"):
                fn = getattr(mod, fn_name, None)
                if callable(fn):
                    req = [p for p in inspect.signature(fn).parameters.values() if p.default is inspect.Parameter.empty]
                    if not req:
                        fn()
                        break
        out = buf.getvalue() or f"تم تشغيل {script_name} بنجاح."
    return JSONResponse({"script": script_name, "output": out})


@app.get("/api/attacks/500")
async def api_attacks_500(
    q: str = Query(default=""),
    domain: str = Query(default="ALL"),
    severity: str = Query(default="ALL"),
    offset: int = Query(default=0, ge=0),
    limit: int = Query(default=100, ge=1, le=500),
):
    ql = q.strip().lower()
    flt = [
        x for x in ATTACKS_500
        if (domain == "ALL" or x["domain"] == domain)
        and (severity == "ALL" or x["severity"] == severity)
        and (not ql or ql in x["title"].lower() or ql in x["code"].lower() or ql in x["summary"].lower() or ql in x["domain_ar"].lower())
    ]
    return JSONResponse({"total_catalog": len(ATTACKS_500), "matched": len(flt), "items": flt[offset:offset + limit]})


@app.post("/api/attacks/simulate/{attack_id}")
async def api_attack_simulate(attack_id: int):
    it = next((x for x in ATTACKS_500 if x["id"] == attack_id), None)
    if not it:
        raise HTTPException(status_code=404, detail="غير موجود")
    dg = hashlib.sha256(f"{it['code']}:{time.time_ns()}".encode()).hexdigest()[:24]
    txt = "\n".join([
        "============================================================",
        f" 🛡️ CRYPTORADAR LAB SIMULATION — {it['code']}",
        "============================================================",
        f"⚡ Title      : {it['title']}",
        f"🧭 Domain     : {it['domain_ar']}",
        f"🔥 Severity   : {it['severity']} | CVSS: {it['cvss_sim']}",
        f"🔑 Trace ID   : {dg}",
        "------------------------------------------------------------",
        f"[1] Threat Model : {it['summary']}",
        "[2] Safe Context : Isolated synthetic lab simulation.",
        f"[3] Mitigation   : {it['mitigation']}",
    ])
    return JSONResponse({"item": it, "simulation_output": txt})


@app.get("/api/kali-wireshark/catalog")
async def api_kali_wireshark(q: str = Query(default=""), target: str = Query(default="target.lab.local")):
    ct = "".join(c for c in target.strip() if c.isalnum() or c in ".-:") or "target.lab.local"
    ql = q.strip().lower()
    k_out = [{**k, "generated_cmd": k["cmd"].format(target=ct)} for k in KALI_TOOLS if not ql or ql in k["tool"].lower() or ql in k["desc"].lower() or ql in k["category"].lower()]
    w_out = [w for w in WIRESHARK_FILTERS if not ql or ql in w["name"].lower() or ql in w["filter"].lower() or ql in w["purpose"].lower()]
    return JSONResponse({"target": ct, "kali_tools": k_out, "wireshark_filters": w_out})


WORKSTATION_HTML = r"""
    <h1>🧪 مختبر CryptoRadar المتكامل (RSA • المختبر الحي • 500 هجمة • Kali & Wireshark)</h1>
    <p style="color:#94a3b8;">بيئة مختبرية موحدة تجمع تحليل وكسر RSA، التشغيل الحي لسكربتات M2، مصفوفة 500 سيناريو، وترسانة أدوات Kali وفلاتر Wireshark.</p>

    <div style="display:flex; gap:10px; flex-wrap:wrap; margin:18px 0 22px 0; background:#0f172a; padding:12px; border-radius:12px; border:1px solid #334155;">
      <button type="button" id="btn-tab-rsa" onclick="switchTab('rsa')" style="margin-top:0; background:#0284c7; padding:10px 18px;">1. 🔓 مختبر فك RSA</button>
      <button type="button" id="btn-tab-live" onclick="switchTab('live')" style="margin-top:0; background:#1e293b; border:1px solid #475569; padding:10px 18px;">2. ⚡ المختبر الحي (M2)</button>
      <button type="button" id="btn-tab-500" onclick="switchTab('500')" style="margin-top:0; background:#1e293b; border:1px solid #475569; padding:10px 18px;">3. ⚔️ مصفوفة 500 هجمة</button>
      <button type="button" id="btn-tab-kali" onclick="switchTab('kali')" style="margin-top:0; background:#1e293b; border:1px solid #475569; padding:10px 18px;">4. 🐉 أدوات Kali & Wireshark</button>
    </div>

    <!-- TAB 1: RSA CRACKER -->
    <div id="tab-rsa" class="ws-tab">
      <div class="tool-box" style="margin-top:0; margin-bottom:20px;">
        <div style="display:flex; gap:10px; flex-wrap:wrap; margin-bottom:14px; align-items:center;">
          <label style="font-weight:bold; color:#e2e8f0;">✉️ الرسالة السرية:</label>
          <input id="secret_msg" type="text" value="CRYPTO_RADAR_SECRET_2026" style="flex:1; min-width:220px; margin-top:0; background:#0f172a; color:#4ade80; border:1px solid #475569; padding:9px 12px; border-radius:8px; font-family:monospace;" />
        </div>
        <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(170px, 1fr)); gap:10px;">
          <button type="button" onclick="genTarget('fermat')" style="margin-top:0; background:#0284c7; padding:10px;">🔓 Fermat (512-bit)</button>
          <button type="button" onclick="genTarget('wiener')" style="margin-top:0; background:#7c3aed; padding:10px;">🟣 Wiener (512-bit)</button>
          <button type="button" onclick="genTarget('pollard_p1')" style="margin-top:0; background:#d97706; padding:10px;">🟠 Pollard p-1 (256-bit)</button>
          <button type="button" onclick="genTarget('small_e')" style="margin-top:0; background:#db2777; padding:10px;">🩷 Small e=3 (512-bit)</button>
          <button type="button" onclick="genTarget('classic')" style="margin-top:0; background:#059669; padding:10px;">🟢 Classic (64-bit)</button>
          <button type="button" onclick="genTarget('strong')" style="margin-top:0; background:#334155; border:1px solid #64748b; padding:10px;">🛡️ محصّن (1024-bit)</button>
        </div>
        <div id="gen_status" style="margin-top:12px; color:#facc15; font-size:13.5px; font-weight:bold;"></div>
      </div>

      <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(340px, 1fr)); gap:20px;">
        <div class="tool-box" style="margin-top:0;">
          <h3 style="margin-top:0; color:#38bdf8;">🔑 بيانات المفتاح والنص المشفر</h3>
          <label style="display:block; margin-bottom:4px;">Modulus (N):</label>
          <textarea id="rsa_n" rows="3" placeholder="أدخل قيمة N..." style="width:100%; background:#0f172a; color:#38bdf8; border:1px solid #475569; border-radius:8px; padding:10px; font-family:monospace; direction:ltr;"></textarea>
          <div style="display:grid; grid-template-columns:1fr 2fr; gap:10px; margin-top:12px;">
            <div>
              <label style="display:block; margin-bottom:4px;">Exponent (e):</label>
              <input id="rsa_e" type="text" value="65537" style="margin-top:0; background:#0f172a; color:#fff; border:1px solid #475569; border-radius:8px; padding:9px; font-family:monospace; direction:ltr;" />
            </div>
            <div>
              <label style="display:block; margin-bottom:4px;">وضع الهجوم:</label>
              <select id="attack_mode" style="width:100%; background:#0f172a; color:#facc15; border:1px solid #475569; border-radius:8px; padding:9px; font-weight:bold;">
                <option value="auto">⚡ تلقائي شامل (Auto)</option>
                <option value="fermat">🔓 Fermat</option>
                <option value="wiener">🟣 Wiener</option>
                <option value="pollard_p1">🟠 Pollard p-1</option>
                <option value="small_e">🩷 Small e</option>
                <option value="rho">🟢 Pollard Rho</option>
              </select>
            </div>
          </div>
          <label style="display:block; margin-top:12px; margin-bottom:4px;">Ciphertext (C):</label>
          <textarea id="rsa_c" rows="3" placeholder="أدخل قيمة C..." style="width:100%; background:#0f172a; color:#f472b6; border:1px solid #475569; border-radius:8px; padding:10px; font-family:monospace; direction:ltr;"></textarea>
          <label style="display:block; margin-top:12px; margin-bottom:4px;">N2 (اختياري — لفحص العامل المشترك GCD):</label>
          <input id="rsa_n2" type="text" placeholder="أدخل N2 إذا أردت اختبار Common Factor..." style="margin-top:0; background:#0f172a; color:#94a3b8; border:1px solid #475569; border-radius:8px; padding:9px; font-family:monospace; direction:ltr;" />
          <button type="button" onclick="launchCrack()" style="width:100%; margin-top:16px; background:linear-gradient(135deg,#dc2626,#b91c1c); padding:12px; font-size:15px;">
            🚀 بدء فك RSA واستخراج المفتاح الخاص
          </button>
        </div>

        <div style="background:#0f172a; border:1px solid #334155; border-radius:14px; padding:22px;">
          <h3 style="margin-top:0; color:#38bdf8;">📊 النتيجة والتحليل</h3>
          <div id="banner" style="padding:12px; border-radius:8px; background:#1e293b; color:#cbd5e1; margin-bottom:12px; font-weight:bold;">⏳ بانتظار التنفيذ...</div>
          <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px; margin-bottom:12px; font-size:13.5px;">
            <div style="background:#1e293b; padding:10px; border-radius:8px;">🔢 الطول: <strong id="res_bits">-</strong></div>
            <div style="background:#1e293b; padding:10px; border-radius:8px;">⏱️ الزمن: <strong id="res_time">-</strong></div>
          </div>
          <div style="background:#020617; border:1px solid #1e293b; padding:12px; border-radius:8px; margin-bottom:12px;">
            <div style="color:#94a3b8; font-size:12px;">📜 النص المفكوك (Plaintext):</div>
            <div id="res_plain" style="color:#4ade80; font-family:monospace; font-weight:bold; word-break:break-all; margin-top:4px; direction:ltr; text-align:left;">---</div>
          </div>
          <div style="background:#1e293b; padding:10px; border-radius:8px; font-family:monospace; font-size:12px; max-height:140px; overflow-y:auto; direction:ltr; text-align:left;">
            <div>p = <span id="res_p">-</span></div>
            <div>q = <span id="res_q">-</span></div>
            <div>d = <span id="res_d">-</span></div>
          </div>
          <pre id="logs" style="background:#020617; color:#22c55e; border:1px solid #334155; padding:12px; border-radius:8px; height:120px; overflow-y:auto; margin-top:12px; font-size:12px; direction:ltr; text-align:left; white-space:pre-wrap;"></pre>
        </div>
      </div>
    </div>

    <!-- TAB 2: LIVE M2 LAB -->
    <div id="tab-live" class="ws-tab" style="display:none;">
      <div class="tool-box" style="margin-top:0;">
        <h3 style="margin-top:0; color:#38bdf8;">⚡ التشغيل الحي لجميع سكربتات ومختبرات M2 (Shor IQFT • Signing Misuse • Vault • Attacks)</h3>
        <div style="display:grid; grid-template-columns:repeat(auto-fill, minmax(220px, 1fr)); gap:12px; margin-bottom:18px;">
          __SCRIPT_CARDS__
        </div>
        <pre id="term" style="background:#020617; color:#22c55e; border:1px solid #334155; padding:16px; border-radius:10px; min-height:240px; max-height:440px; overflow-y:auto; direction:ltr; text-align:left; white-space:pre-wrap; font-family:monospace; font-size:13px;">اختر مختبراً لتشغيله...</pre>
      </div>
    </div>

    <!-- TAB 3: 500-ATTACK MATRIX -->
    <div id="tab-500" class="ws-tab" style="display:none;">
      <div class="tool-box" style="margin-top:0; margin-bottom:18px;">
        <h3 style="margin-top:0; color:#38bdf8;">⚔️ مصفوفة 500 هجمة وسيناريو (12 مجالاً أمنياً)</h3>
        <div style="display:grid; grid-template-columns:2fr 1.5fr 1fr auto; gap:10px;">
          <input id="aq" type="text" placeholder="🔍 ابحث بالكود أو العنوان أو المجال..." oninput="loadAttacks()" style="margin-top:0;" />
          <select id="ad" onchange="loadAttacks()" style="background:#0f172a; color:#e2e8f0; border:1px solid #334155; border-radius:8px; padding:9px;">__DOMAIN_OPTS__</select>
          <select id="asv" onchange="loadAttacks()" style="background:#0f172a; color:#e2e8f0; border:1px solid #334155; border-radius:8px; padding:9px;">
            <option value="ALL">🔥 كل الخطورات</option>
            <option value="Critical">🔴 Critical</option>
            <option value="High">🟠 High</option>
            <option value="Medium">🔵 Medium</option>
          </select>
          <button type="button" onclick="loadAttacks()" style="margin-top:0; padding:9px 16px;">🔄 تحديث</button>
        </div>
        <div id="ast" style="margin-top:10px; color:#38bdf8; font-weight:bold; font-size:13.5px;"></div>
      </div>
      <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(340px, 1fr)); gap:18px;">
        <div id="alist" style="max-height:620px; overflow-y:auto;"></div>
        <div style="background:#0f172a; border:1px solid #334155; border-radius:14px; padding:18px; position:sticky; top:84px; align-self:start;">
          <h3 style="margin-top:0; color:#38bdf8;">🧪 مخرجات المحاكاة الآمنة</h3>
          <pre id="asim" style="background:#020617; color:#4ade80; border:1px solid #334155; padding:14px; border-radius:10px; min-height:240px; direction:ltr; text-align:left; white-space:pre-wrap; font-family:monospace; font-size:12.5px;">اختر أي سيناريو واضغط تشغيل المحاكاة...</pre>
        </div>
      </div>
    </div>

    <!-- TAB 4: KALI & WIRESHARK -->
    <div id="tab-kali" class="ws-tab" style="display:none;">
      <div class="tool-box" style="margin-top:0; margin-bottom:18px;">
        <h3 style="margin-top:0; color:#38bdf8;">🐉 ترسانة أدوات Kali Linux و🦈 فلاتر Wireshark</h3>
        <div style="display:grid; grid-template-columns:1fr 2fr auto; gap:10px;">
          <input id="kt" type="text" value="target.lab.local" placeholder="الهدف (Target)" oninput="loadKali()" style="margin-top:0; font-family:monospace; direction:ltr;" />
          <input id="kq" type="text" placeholder="🔍 ابحث عن أداة Kali أو فلتر Wireshark..." oninput="loadKali()" style="margin-top:0;" />
          <button type="button" onclick="loadKali()" style="margin-top:0; background:#059669; padding:9px 18px;">⚡ توليد الأوامر</button>
        </div>
      </div>
      <div style="display:grid; grid-template-columns:repeat(auto-fit, minmax(340px, 1fr)); gap:18px;">
        <div class="tool-box" style="margin-top:0;"><h3 style="margin-top:0; color:#4ade80;">🐉 Kali Linux (20 أداة)</h3><div id="kl"></div></div>
        <div class="tool-box" style="margin-top:0;"><h3 style="margin-top:0; color:#facc15;">🦈 Wireshark & tshark (18 فلتراً)</h3><div id="wl"></div></div>
      </div>
    </div>

    <script>
      let attacksLoaded = false;
      let kaliLoaded = false;

      function switchTab(name) {
        ['rsa', 'live', '500', 'kali'].forEach(function(t) {
          var el = document.getElementById('tab-' + t);
          var btn = document.getElementById('btn-tab-' + t);
          if (el) el.style.display = (t === name) ? 'block' : 'none';
          if (btn) btn.style.background = (t === name) ? '#0284c7' : '#1e293b';
        });
        if (name === '500' && !attacksLoaded) loadAttacks();
        if (name === 'kali' && !kaliLoaded) loadKali();
      }

      async function genTarget(type) {
        var msg = document.getElementById('secret_msg').value || 'SECRET';
        document.getElementById('gen_status').textContent = '⏳ جاري التوليد...';
        var res = await fetch('/api/rsa/generate', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify({type: type, message: msg})
        });
        var data = await res.json();
        document.getElementById('rsa_n').value = data.n;
        document.getElementById('rsa_e').value = data.e;
        document.getElementById('rsa_c').value = data.c;
        document.getElementById('gen_status').textContent = '✅ ' + data.description;
      }

      async function launchCrack() {
        var payload = {
          n: document.getElementById('rsa_n').value,
          e: document.getElementById('rsa_e').value,
          c: document.getElementById('rsa_c').value,
          n2: document.getElementById('rsa_n2').value,
          mode: document.getElementById('attack_mode').value
        };
        document.getElementById('banner').textContent = '⏳ جاري التحليل...';
        var res = await fetch('/api/rsa/crack', {
          method: 'POST',
          headers: {'Content-Type': 'application/json'},
          body: JSON.stringify(payload)
        });
        var data = await res.json();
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

      async function runScript(btn) {
        var s = btn.getAttribute('data-s');
        var term = document.getElementById('term');
        term.textContent = '[*] جاري تشغيل ' + s + '...';
        var res = await fetch('/api/run-lab/' + encodeURIComponent(s), {method: 'POST'});
        var data = await res.json();
        term.textContent = data.output || data.detail || 'انتهى التنفيذ.';
      }

      async function loadAttacks() {
        attacksLoaded = true;
        var q = document.getElementById('aq').value;
        var d = document.getElementById('ad').value;
        var s = document.getElementById('asv').value;
        var res = await fetch('/api/attacks/500?q=' + encodeURIComponent(q) + '&domain=' + encodeURIComponent(d) + '&severity=' + encodeURIComponent(s) + '&limit=100');
        var data = await res.json();
        document.getElementById('ast').textContent = '📊 الإجمالي: ' + data.total_catalog + ' / المطابق: ' + data.matched;
        var items = data.items || [];
        if (!items.length) {
          document.getElementById('alist').innerHTML = '<div class="tool-box">لا توجد سيناريوهات مطابقة.</div>';
          return;
        }
        document.getElementById('alist').innerHTML = items.map(function(x) {
          var bg = x.severity === 'Critical' ? '#7f1d1d' : (x.severity === 'High' ? '#78350f' : '#0c4a6e');
          return '<div style="background:#0f172a; border:1px solid #334155; border-radius:12px; padding:14px; margin-bottom:12px;">' +
            '<div style="display:flex; justify-content:space-between; align-items:center; gap:8px;">' +
              '<span style="font-family:monospace; color:#38bdf8; font-weight:bold;">' + x.code + '</span>' +
              '<span style="padding:3px 10px; border-radius:20px; font-size:11.5px; font-weight:bold; background:' + bg + ';">' + x.severity + ' • CVSS ' + x.cvss_sim + '</span>' +
            '</div>' +
            '<div style="font-weight:bold; margin:8px 0 4px 0;">' + x.title + '</div>' +
            '<div style="color:#94a3b8; font-size:12px; margin-bottom:6px;">' + x.domain_ar + '</div>' +
            '<div style="font-size:12.5px; color:#cbd5e1; line-height:1.6; margin-bottom:10px;">' + x.summary + '</div>' +
            '<button type="button" onclick="simAttack(' + x.id + ')" style="margin-top:0; background:#dc2626; padding:7px 14px; font-size:12.5px;">▶ تشغيل المحاكاة</button>' +
          '</div>';
        }).join('');
      }

      async function simAttack(id) {
        var asim = document.getElementById('asim');
        asim.textContent = '[*] جاري تشغيل المحاكاة الآمنة...';
        var res = await fetch('/api/attacks/simulate/' + id, {method: 'POST'});
        var data = await res.json();
        asim.textContent = data.simulation_output || '';
      }

      function copyTxt(btn) {
        var pre = btn.previousElementSibling;
        if (navigator.clipboard && pre) {
          navigator.clipboard.writeText(pre.textContent);
        }
        var old = btn.textContent;
        btn.textContent = '✅';
        setTimeout(function() { btn.textContent = old; }, 1200);
      }

      async function loadKali() {
        kaliLoaded = true;
        var t = document.getElementById('kt').value;
        var q = document.getElementById('kq').value;
        var res = await fetch('/api/kali-wireshark/catalog?target=' + encodeURIComponent(t) + '&q=' + encodeURIComponent(q));
        var data = await res.json();
        var ktools = data.kali_tools || [];
        document.getElementById('kl').innerHTML = ktools.length ? ktools.map(function(k) {
          return '<div style="background:#0f172a; border:1px solid #334155; border-radius:10px; padding:12px; margin-bottom:10px;">' +
            '<div style="display:flex; justify-content:space-between; gap:8px; flex-wrap:wrap; align-items:center;">' +
              '<strong style="font-family:monospace; color:#4ade80;">🔧 ' + k.tool + '</strong>' +
              '<span style="color:#94a3b8; font-size:11.5px;">' + k.category + '</span>' +
            '</div>' +
            '<div style="font-size:12.5px; color:#cbd5e1; margin:6px 0;">' + k.desc + '</div>' +
            '<div style="display:flex; gap:6px; align-items:center;">' +
              '<pre style="flex:1; background:#020617; color:#38bdf8; padding:8px; border-radius:7px; margin:0; direction:ltr; text-align:left; overflow:auto; font-family:monospace; font-size:12px;">' + k.generated_cmd + '</pre>' +
              '<button type="button" onclick="copyTxt(this)" style="margin-top:0; background:#1e293b; border:1px solid #475569; padding:7px 10px;">📋</button>' +
            '</div>' +
          '</div>';
        }).join('') : '<p>لا توجد أدوات مطابقة.</p>';

        var wfilters = data.wireshark_filters || [];
        document.getElementById('wl').innerHTML = wfilters.length ? wfilters.map(function(w) {
          return '<div style="background:#0f172a; border:1px solid #334155; border-radius:10px; padding:12px; margin-bottom:10px;">' +
            '<div style="display:flex; justify-content:space-between; gap:8px; flex-wrap:wrap; align-items:center;">' +
              '<strong style="color:#facc15;">🦈 ' + w.name + '</strong>' +
              '<span style="color:#94a3b8; font-size:11.5px;">' + w.type + '</span>' +
            '</div>' +
            '<div style="font-size:12.5px; color:#cbd5e1; margin:6px 0;">' + w.purpose + '</div>' +
            '<div style="display:flex; gap:6px; align-items:center;">' +
              '<pre style="flex:1; background:#020617; color:#f472b6; padding:8px; border-radius:7px; margin:0; direction:ltr; text-align:left; overflow:auto; font-family:monospace; font-size:12px;">' + w.filter + '</pre>' +
              '<button type="button" onclick="copyTxt(this)" style="margin-top:0; background:#1e293b; border:1px solid #475569; padding:7px 10px;">📋</button>' +
            '</div>' +
          '</div>';
        }).join('') : '<p>لا توجد فلاتر مطابقة.</p>';
      }

      window.addEventListener('DOMContentLoaded', function() {
        setTimeout(function() {
          if (!attacksLoaded) loadAttacks();
          if (!kaliLoaded) loadKali();
        }, 120);
      });
    </script>
"""


@app.get("/workstation", response_class=HTMLResponse)
def workstation_page():
    scripts = sorted(p.name for p in LABS_DIR.glob("*.py") if not p.name.startswith("__")) if LABS_DIR.exists() else []
    script_cards = "".join(
        f'<div style="background:#0f172a; border:1px solid #334155; border-radius:10px; padding:12px;">'
        f'<div style="font-weight:bold; font-family:monospace; font-size:13px; margin-bottom:8px; direction:ltr; text-align:left; color:#38bdf8;">{s}</div>'
        f'<button type="button" data-s="{s}" onclick="runScript(this)" style="margin-top:0; width:100%; background:#0284c7; padding:8px; font-size:13px;">▶ تشغيل</button>'
        f'</div>'
        for s in scripts
    )
    dopts = '<option value="ALL">🌐 كل المجالات (12 فئة)</option>' + "".join(
        f'<option value="{c}">{a}</option>' for c, a, _ in ATTACK_DOMAINS
    )
    content = WORKSTATION_HTML.replace("__SCRIPT_CARDS__", script_cards).replace("__DOMAIN_OPTS__", dopts)
    return page_wrapper("المختبر المتكامل", content)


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



from m6_ui.v2_extensions import router as v2_router
app.include_router(v2_router)

from fastapi.staticfiles import StaticFiles as _StaticFiles
from starlette.responses import Response as _StarletteResponse
from m6_ui.quantum_arena import router as _qa_router

if not any(getattr(r, "path", "") == "/static" for r in app.routes):
    app.mount("/static", _StaticFiles(directory="m6_ui/static"), name="static")

app.include_router(_qa_router)

@app.middleware("http")
async def _qa_floating_switch(request, call_next):
    resp = await call_next(request)
    if "text/html" in resp.headers.get("content-type", "") and not request.url.path.startswith("/v2/quantum-arena"):
        raw = b"".join([chunk async for chunk in resp.body_iterator])
        btn = (
            b"<a href=\"/v2/quantum-arena\" style=\"position:fixed;bottom:18px;left:18px;z-index:9999;"
            b"background:linear-gradient(135deg,#6d28d9,#0284c7);color:#fff;padding:10px 16px;"
            b"border-radius:12px;font-family:sans-serif;font-weight:700;font-size:13px;"
            b"text-decoration:none;box-shadow:0 8px 24px rgba(109,40,217,0.45);border:1px solid #a78bfa;\">"
            b"&#9883;&#65039; &#1575;&#1604;&#1576;&#1610;&#1574;&#1577; &#1575;&#1604;&#1603;&#1605;&#1608;&#1605;&#1610;&#1577; 3D</a>"
        )
        raw = raw.replace(b"</body>", btn + b"</body>", 1) if b"</body>" in raw else raw + btn
        hdrs = dict(resp.headers)
        hdrs.pop("content-length", None)
        return _StarletteResponse(content=raw, status_code=resp.status_code, headers=hdrs, media_type="text/html")
    return resp

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("m6_ui.app:app", host="0.0.0.0", port=8000, reload=False)
