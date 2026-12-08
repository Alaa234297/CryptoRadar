# 🎯 CryptoRadar

**منصة اكتشاف وإثبات وترتيب مخاطر RSA والتحقق من أمان الهجرة إلى التشفير ما بعد الكمي**

مشروع تخرج يكتشف استخدامات RSA بالأنظمة، يثبت داخل مختبر معزول أي ضعف قابل للكسر اليوم، يرتّب التعرض للحاسوب الكمي مستقبلًا، ويتحقق من سلامة الهجرة إلى ML-KEM وML-DSA.

---

## المعمارية

CryptoRadar/
m1_discover      اكتشاف RSA من شهادات SSH JWT وكود Python
m2_prove         8 هجمات وكاشفات RSA حقيقية
m3_quantum       محرك معادلة Mosca
m4_migration     8 كاشفات أمان لعيوب الهجرة
m5_radar         دمج النتائج وتقرير PDF
m6_ui            واجهة ويب تفاعلية سبع صفحات
tests            27 اختبار pytest
data             مخرجات التشغيل

---

## التثبيت والتشغيل

### المتطلبات
Python 3.10 أو أحدث. WSL2 أو Linux موصى به.

### الإعداد

python3 -m venv venv
source venv/bin/activate
pip install cryptography pycryptodome sympy gmpy2 pyjwt liboqs-python fastapi uvicorn python-multipart reportlab pytest

ملاحظة: liboqs-python يبني مكتبة C من المصدر تلقائيًا عند أول استيراد. التثبيت الأول قد يأخذ 5 إلى 10 دقائق.

---

## تشغيل المنصة بالكامل

python3 m1_discover/cbom_builder.py
python3 m1_discover/cyclonedx_exporter.py
python3 m3_quantum/mosca_engine.py
python3 m4_migration/downgrade_detector.py
python3 m5_radar/radar_engine.py
python3 m5_radar/pdf_report_generator.py

## تشغيل الواجهة التفاعلية

python3 m6_ui/app.py

ثم افتح المتصفح على العنوان: http://localhost:8000

---

## استخدام كل وحدة

### M1 - الاكتشاف

cert_parser.py يحلل شهادات X.509 ويستخرج تفاصيل RSA
ssh_parser.py يحلل مفاتيح SSH العامة
jwt_parser.py يحلل توكنات JWT ويكشف خطر RS256 مقابل HS256
code_parser.py يحلل كود Python عبر AST لاكتشاف توليد RSA
cbom_builder.py يدمج نتائج الأربعة بملف CBOM موحّد
cyclonedx_exporter.py يصدّر CBOM بصيغة CycloneDX 1.6 القياسية

### M2 - إثبات الضعف (8 هجمات وكاشفات حقيقية)

Direct Factorization في small_key_attack.py المرجع Pollard 1975
Fermat Factorization في fermat_attack.py المرجع Fermat 1643
Common Factor و Batch GCD في common_factor_attack.py و batch_gcd.py المرجع Heninger 2012
Wiener Attack في wiener_attack.py المرجع Wiener 1990
Timing Attack في timing_attack.py المرجع Kocher 1996
Hastad Broadcast في hastad_attack.py المرجع Hastad 1988
Padding Oracle في padding_oracle_attack.py المرجع Bleichenbacher 1998
Bit Density Anomaly في sparse_modulus_detector.py المرجع تقرير بحثي يونيو 2026

محرك موحّد attack_orchestrator.py يجرّب كل الهجمات تلقائيًا على أي مفتاح
اختبار علمي benchmark.py يقيس منحنى الصعوبة الأسي

### M3 - الخطر الكمي

mosca_engine.py يطبّق معادلة Mosca على كل أصل من CBOM

### M4 - التحقق من الهجرة (8 كاشفات تلقائية)

Downgrade Detector في downgrade_detector.py يكتشف قبول RSA بعد الهجرة
KDF Checker في kdf_checker.py يكتشف غياب اشتقاق المفاتيح
Hybrid Correctness Oracle في hybrid_correctness_oracle.py يكتشف دمج هجين ناقص
Transcript Binding Checker في transcript_binding_checker.py يكتشف دمج بلا ربط
Size Overflow Checker في size_overflow_checker.py يكتشف تجاوز حدود البنية التحتية
Algorithm Confusion Checker في algorithm_confusion_checker.py يكتشف قبول RS256 بعد ML-DSA
Format and Verification Checker في format_and_verification_checker.py يكتشف عدم تحقق الصيغة وفشل التحقق

### M5 - الرادار والتقرير

radar_engine.py يدمج نتائج M1 و M3 و M4 ويرتبها حسب الأولوية
pdf_report_generator.py يولّد تقريرًا بحثيًا من 8 أقسام

### M6 - الواجهة (سبع صفحات)

الرئيسية الجرد الضعف الحالي الخطر الكمي الهجرة الرادار أداة فك RSA التفاعلية

---

## النتائج والإنجازات

منصة متكاملة end-to-end ست وحدات مترابطة
8 هجمات وكاشفات RSA منفّذة فعليًا وليست موثقة نظريًا فقط
Batch GCD بمنهجية مطابقة لورقة Heninger 2012
تشفير ما بعد كمي حقيقي بالكامل ML-KEM-768 و ML-DSA-65 عبر liboqs
8 من 8 عيوب هجرة مغطاة بكاشفات تلقائية الجدول الأصلي كامل
27 اختبار pytest صفر إنذارات كاذبة بالاختبارات الإحصائية
توافق مع معايير صناعية CycloneDX 1.6 و NIST FIPS 203 و204 و205

---

## الاختبارات

python3 -m pytest tests/ -v

27 اختبار يغطون محرك الهجوم بناء CBOM منطق الرادار كاشف انحراف كثافة البتات

---

## المراجع العلمية

Rivest Shamir Adleman 1977
Wiener 1990
Kocher 1996
Bleichenbacher 1998
Hastad 1988
Heninger وآخرون 2012
Nemec وآخرون 2017
Keyfactor 2022

---

## القيود المعروفة

ROCA Detection تم تنفيذ مبدأ البصمة الرياضية لكن الكشف الكامل لثغرة Infineon الحقيقية يتطلب خوارزمية Coppersmith وهي خارج النطاق الزمني لهذا المشروع تم توثيق هذا الحد بصدق كامل بالكود نفسه

Padding Oracle تطبيق مبدئي يثبت جوهر تسريب المعلومات وليس التنفيذ الكامل لخوارزمية Bleichenbacher

Bit Density Detector أداة كشف شذوذ إحصائي عام مستوحاة من بحث حديث وليست محاكاة دقيقة لآلية خلل RNG الأصلي

---

## المبادئ الأخلاقية

جميع المفاتيح المستخدمة بالهجمات اصطناعية ومولّدة داخليًا فقط
لا يتم اختبار أنظمة حقيقية بدون إذن صريح
لا يتم نشر أدوات هجوم جاهزة أو مفاتيح خاصة حقيقية
كل الكسر يتم داخل مختبر معزول بالكامل

---

## المؤلف

مشروع تخرج CryptoRadar 2026

---

## ترقيات الإصدار v2.0 (Unified Cryptographic Auditing Platform)

تمت ترقية **CryptoRadar** ليعمل كمنصة تدقيق تشفير موحدة متكاملة مع واجهة `FastAPI` الأساسية (`m6_ui/app.py`):

### 1. الميزات الجديدة
* **محرك الفحص الدلالي (`AST Engine`):** تحليل شجرة بناء الجملة المجردة لكود بايثون لتجنب الإنذارات الكاذبة واكتشاف `CWE-798` (Hardcoded Secrets)، `CWE-328` (MD5/SHA-1)، `CWE-326` (RSA < 2048)، `CWE-327` (AES-ECB)، `CWE-329` (Static Nonce/IV)، و `CWE-338` (Insecure PRNG).
* **فحص مستودعات GitHub مباشرة:** فحص ملفات البايثون في أي مستودع عام عبر الرابط وتوليد تقارير موحدة.
* **الامتثال للمعايير الصناعية (`CBOM` & `SARIF`):** تصدير قائمة مواد التشفير بصيغة **CycloneDX 1.6 JSON** وتقارير **SARIF v2.1.0** مع اقتراح الكود الآمن البديل (`Auto-Remediation`).
* **مختبر تدقيق متانة مفاتيح RSA:** فحص تقارب الأعداد الأولية (**Fermat**)، وصغر الأس الخاص (**Wiener**)، والعوامل المشتركة (**Batch GCD**).
* **سجل الفحوصات التاريخي (`SQLite`):** حفظ جميع الفحوصات تلقائياً في `data/scan_history.db` وعرض منحنى بياني لتطور درجة أمان المشروع.

### 2. التشغيل والروابط
* تشغيل المنصة: `python -m m6_ui.app`
* الواجهة الرئيسية (7 صفحات): `http://localhost:8000`
* الفاحص الدلالي (AST + GitHub + CBOM): `http://localhost:8000/v2/scanner`
* مختبر تدقيق RSA المتقدم: `http://localhost:8000/v2/rsa-audit`
* سجل الفحوصات والمنحنى البياني: `http://localhost:8000/v2/history`

### 3. التكامل المستمر (`CI/CD` عبر GitHub Actions)
لتشغيل الفحص وتصدير ملف `SARIF` تلقائياً عبر `.github/workflows/cryptoradar.yml`:
`python sarif_exporter.py .`
