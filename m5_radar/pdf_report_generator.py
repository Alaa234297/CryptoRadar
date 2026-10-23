"""
M5 - مولّد التقرير النهائي
يجمع كل نتائج المشروع (CBOM، الرادار، الهجمات) بملف PDF احترافي واحد
"""

import json
import os
import sys
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from utils import get_logger

from reportlab.lib.pagesizes import A4
from reportlab.lib import colors
from reportlab.lib.units import cm
from reportlab.platypus import (
    SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
)
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER

logger = get_logger("M5.pdf_report")

DATA_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
OUTPUT_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")


def load_json(filename):
    path = os.path.join(DATA_DIR, filename)
    if not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)


def generate_pdf_report(output_filename: str = "CryptoRadar_Final_Report.pdf"):
    logger.info("بدء توليد التقرير النهائي PDF")

    cbom = load_json("cbom_output.json") or []
    radar_data = load_json("radar_output.json") or {"asset_radar": [], "migration_radar": []}
    asset_radar = radar_data.get("asset_radar", [])
    migration_radar = radar_data.get("migration_radar", [])
    quantum = load_json("quantum_assessment.json") or []

    output_path = os.path.join(OUTPUT_DIR, output_filename)
    doc = SimpleDocTemplate(output_path, pagesize=A4,
                             topMargin=2*cm, bottomMargin=2*cm,
                             leftMargin=2*cm, rightMargin=2*cm)

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("TitleCustom", parent=styles["Title"],
                                   fontSize=24, textColor=colors.HexColor("#0f172a"),
                                   alignment=TA_CENTER, spaceAfter=10)
    subtitle_style = ParagraphStyle("SubtitleCustom", parent=styles["Normal"],
                                      fontSize=12, textColor=colors.HexColor("#64748b"),
                                      alignment=TA_CENTER, spaceAfter=30)
    heading_style = ParagraphStyle("HeadingCustom", parent=styles["Heading2"],
                                     fontSize=16, textColor=colors.HexColor("#0369a1"),
                                     spaceBefore=20, spaceAfter=10)
    body_style = styles["Normal"]

    elements = []

    # صفحة العنوان
    elements.append(Spacer(1, 4*cm))
    elements.append(Paragraph("CryptoRadar", title_style))
    elements.append(Paragraph("تقرير أمان التشفير - اكتشاف واثبات وترتيب مخاطر RSA", subtitle_style))
    elements.append(Paragraph(f"تاريخ التوليد: {datetime.now().strftime('%Y-%m-%d %H:%M')}", subtitle_style))
    elements.append(PageBreak())

    # قسم 1: ملخص تنفيذي
    elements.append(Paragraph("1. الملخص التنفيذي", heading_style))
    critical_count = sum(1 for r in migration_radar if "حرجة" in r.get("severity", ""))
    summary_text = f"""
    تم فحص {len(cbom)} أصل تشفيري باستخدام منصة CryptoRadar. تم اكتشاف {len(migration_radar)}
    عيب أمني متعلق بالهجرة إلى التشفير ما بعد الكمي، منها {critical_count} عيب بخطورة حرجة
    يتطلب إصلاحًا فوريًا قبل الإنتاج.
    """
    elements.append(Paragraph(summary_text, body_style))
    elements.append(Spacer(1, 0.5*cm))

    # قسم 2: جدول الأصول المكتشفة
    elements.append(Paragraph("2. الأصول التشفيرية المكتشفة (CBOM)", heading_style))
    if asset_radar:
        table_data = [["المعرف", "النوع", "الخوارزمية", "الخطورة", "الإجراء الموصى به"]]
        for a in asset_radar:
            table_data.append([
                a["asset_id"], a["asset_type"][:20], a["algorithm"],
                a["severity"], a["recommended_action"][:30]
            ])

        t = Table(table_data, colWidths=[2.3*cm, 3.5*cm, 2.2*cm, 2.8*cm, 6.2*cm])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0369a1")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f1f5f9")]),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        elements.append(t)
    else:
        elements.append(Paragraph("لا توجد بيانات أصول متاحة.", body_style))

    elements.append(PageBreak())

    # قسم 3: عيوب الهجرة
    elements.append(Paragraph("3. عيوب الهجرة إلى التشفير ما بعد الكمي", heading_style))
    if migration_radar:
        mig_table_data = [["معرف الهجرة", "نوع العيب", "الخطورة", "آمن؟"]]
        for m in migration_radar:
            mig_table_data.append([
                m["migration_id"], m["defect_type"][:35], m["severity"],
                "نعم" if m["security_pass"] else "لا"
            ])

        t2 = Table(mig_table_data, colWidths=[3.5*cm, 7*cm, 2.5*cm, 2*cm])
        t2.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#dc2626")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#fef2f2")]),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        elements.append(t2)
    else:
        elements.append(Paragraph("لا توجد عيوب هجرة مسجّلة.", body_style))

    elements.append(Spacer(1, 1*cm))

    # قسم 4: التوصيات النهائية
    elements.append(Paragraph("4. التوصيات النهائية", heading_style))
    recommendations = """
    • إصلاح جميع عيوب الهجرة ذات الخطورة الحرجة فورًا قبل أي نشر إنتاجي.<br/>
    • استبدال أي مفاتيح RSA ضعيفة التوليد (مكتشفة بمختبر الإثبات M2) فورًا.<br/>
    • التخطيط لهجرة تدريجية لاستخدامات RSA المعرضة للخطر الكمي حسب الأولوية المحددة بالرادار.<br/>
    • اعتماد اختبارات أمنية مخصصة (ليس فقط وظيفية) لكل عملية هجرة مستقبلية لـ PQC.
    """
    elements.append(Paragraph(recommendations, body_style))

    doc.build(elements)
    logger.info(f"تم توليد التقرير بنجاح: {output_path}")
    return output_path


if __name__ == "__main__":
    path = generate_pdf_report()
    print(f"تم إنشاء التقرير بنجاح: {path}")
