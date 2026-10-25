"""
اختبارات radar_engine الحقيقي (m5_radar)
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "m5_radar"))

from radar_engine import determine_asset_severity, build_migration_radar


def test_small_rsa_key_gets_critical_severity():
    asset = {"is_rsa": True, "key_size": 512, "usage_type": "غير محدد"}
    decision = determine_asset_severity(asset, None)
    assert decision["severity"] == "حرجة"


def test_key_exchange_exposed_quantum_gets_high_severity():
    asset = {"is_rsa": True, "key_size": 2048, "usage_type": "تبادل مفاتيح (Key Exchange)"}
    quantum = {"scenarios": {"متفائل (10 سنوات)": {"exposed": True}}}
    decision = determine_asset_severity(asset, quantum)
    assert decision["severity"] == "عالية"


def test_authentication_usage_gets_medium_low_severity():
    asset = {"is_rsa": True, "key_size": 2048, "usage_type": "مصادقة (Authentication)"}
    decision = determine_asset_severity(asset, None)
    assert decision["severity"] == "متوسطة إلى منخفضة"


def test_non_rsa_asset_gets_low_severity():
    asset = {"is_rsa": False, "usage_type": "غير محدد"}
    decision = determine_asset_severity(asset, None)
    assert decision["severity"] == "منخفضة"


def test_migration_radar_empty_when_no_reports_exist():
    result = build_migration_radar(["data/does_not_exist_1.json", "data/does_not_exist_2.json"])
    assert result == []


def test_asset_severity_never_crashes_on_minimal_data():
    """حتى مع بيانات ناقصة جدًا (dict فاضي)، الدالة لازم ما تنهار وترجع هيكل صحيح"""
    asset = {}
    decision = determine_asset_severity(asset, None)
    assert "severity" in decision
    assert "reason" in decision
    assert "action" in decision
    assert "priority_score" in decision
    assert isinstance(decision["priority_score"], int)
