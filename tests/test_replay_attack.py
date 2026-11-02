"""
اختبارات هجمة Replay والكاشف الموحّد المرتبط فيها
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "m2_prove"))

from replay_attack import run_replay_scenario, check_replay_protection


def test_unprotected_server_accepts_all_replays():
    """خادم بدون أي حماية لازم يقبل كل محاولات الإعادة الثلاث"""
    result = run_replay_scenario(check_jti=False, check_exp=False)
    assert result["successful_executions"] == 3
    assert result["vulnerable_to_replay"] is True


def test_jti_protection_blocks_replays():
    """فحص jti لازم يمنع كل المحاولات بعد الأولى"""
    result = run_replay_scenario(check_jti=True, check_exp=False)
    assert result["successful_executions"] == 1
    assert result["vulnerable_to_replay"] is False


def test_financial_damage_calculation_is_correct():
    """الضرر المالي غير المصرّح به لازم يساوي (عدد التكرارات الزائدة × المبلغ)"""
    result = run_replay_scenario(check_jti=False, check_exp=False, amount_per_transaction=500.0)
    assert result["total_financial_impact"] == 1500.0
    assert result["unauthorized_financial_impact"] == 1000.0


def test_missing_jti_ranked_higher_severity_than_missing_exp():
    """غياب jti (آلية الحماية الأساسية) لازم يُصنف أخطر من غياب exp"""
    missing_jti = check_replay_protection(has_jti=False, has_exp=True)
    missing_exp = check_replay_protection(has_jti=True, has_exp=False)
    assert missing_jti["severity"] == "عالية"
    assert missing_exp["severity"] == "متوسطة"


def test_both_present_is_fully_protected():
    """وجود الحقلين معًا لازم يعطي نتيجة آمنة بالكامل"""
    result = check_replay_protection(has_jti=True, has_exp=True)
    assert result["security_pass"] is True
    assert result["defect_type"] is None


def test_both_missing_is_critical():
    """غياب الحقلين معًا لازم يُصنف حرج"""
    result = check_replay_protection(has_jti=False, has_exp=False)
    assert result["severity"] == "حرجة"
    assert result["security_pass"] is False
