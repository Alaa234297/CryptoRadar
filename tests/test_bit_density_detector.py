"""
اختبارات كاشف انحراف كثافة البتات (bit_density_detector)
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "m2_prove"))

from sparse_modulus_detector import compute_bit_density, compute_z_score, is_bit_density_anomalous


def test_bit_density_sums_to_total():
    """عدد الأصفار + عدد الواحدات لازم يساوي إجمالي البتات"""
    n = 0b110100101010111
    density = compute_bit_density(n)
    assert density["ones_count"] + density["zeros_count"] == density["total_bits"]


def test_z_score_zero_for_perfectly_balanced():
    """رقم متوازن تمامًا (50% واحدات) لازم يعطي z-score قريب من صفر"""
    total_bits = 1000
    observed_ones = 500
    z = compute_z_score(total_bits, observed_ones)
    assert abs(z) < 0.1


def test_z_score_large_for_extreme_bias():
    """انحراف شديد عن 50% لازم يعطي z-score كبير جدًا"""
    total_bits = 1000
    observed_ones = 100  # 10% بس واحدات - شذوذ واضح
    z = compute_z_score(total_bits, observed_ones)
    assert abs(z) > 10


def test_real_rsa_key_is_not_anomalous():
    """مفتاح RSA حقيقي سليم لازم ما يُصنف شاذًا"""
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    n = key.public_key().public_numbers().n
    result = is_bit_density_anomalous(n)
    assert result["anomalous"] is False


def test_biased_number_is_detected_as_anomalous():
    """رقم بكثافة أصفار منحازة بشدة لازم يُكتشف كشاذ"""
    # رقم بـ90% أصفار تقريبًا (شذوذ واضح جدًا)
    biased_binary = "1" + "0" * 900 + "1" * 100
    biased_number = int(biased_binary, 2)
    result = is_bit_density_anomalous(biased_number)
    assert result["anomalous"] is True


def test_no_false_positives_across_multiple_real_keys():
    """عدة مفاتيح RSA حقيقية متتالية - صفر إنذارات كاذبة متوقعة"""
    from cryptography.hazmat.primitives.asymmetric import rsa
    false_positives = 0
    for _ in range(5):
        key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
        n = key.public_key().public_numbers().n
        result = is_bit_density_anomalous(n)
        if result["anomalous"]:
            false_positives += 1
    assert false_positives == 0
