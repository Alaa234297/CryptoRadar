"""
اختبارات محرك الهجوم الموحّد (attack_orchestrator.py)
"""

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "m2_prove"))

from attack_orchestrator import (
    crack_rsa_key,
    try_direct_factorization,
    try_fermat,
    try_common_factor,
    recover_private_key,
)


def test_direct_factorization_breaks_small_key():
    n = 1947340427
    result = try_direct_factorization(n)
    assert result["attempted"] is True
    assert result["success"] is True
    assert result["p"] * result["q"] == n


def test_fermat_breaks_close_primes():
    p, q = 10007, 10009
    n = p * q
    result = try_fermat(n, max_iterations=1000)
    assert result["success"] is True
    assert {result["p"], result["q"]} == {p, q}


def test_fermat_fails_on_distant_primes_with_low_budget():
    p, q = 10007, 99991
    n = p * q
    result = try_fermat(n, max_iterations=50)
    assert result["success"] is False


def test_common_factor_detects_shared_prime():
    shared_p = 10007
    q1, q2 = 10009, 10037
    n1, n2 = shared_p * q1, shared_p * q2
    result = try_common_factor(n1, n2)
    assert result["success"] is True
    assert result["shared_factor"] == shared_p


def test_common_factor_rejects_unrelated_keys():
    n1 = 10007 * 10009
    n2 = 10037 * 10039
    result = try_common_factor(n1, n2)
    assert result["success"] is False


def test_recover_private_key_is_mathematically_correct():
    p, q, e = 10007, 10009, 65537
    n = p * q
    d = recover_private_key(n, e, p, q)

    message = 42
    ciphertext = pow(message, e, n)
    decrypted = pow(ciphertext, d, n)
    assert decrypted == message


def test_crack_rsa_key_end_to_end_weak_key():
    report = crack_rsa_key(1947340427, e=65537)
    assert report["cracked"] is True
    assert report["p"] * report["q"] == 1947340427


def test_crack_rsa_key_end_to_end_strong_key():
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    n = key.public_key().public_numbers().n

    report = crack_rsa_key(n, e=65537, fermat_max_iterations=10000)
    assert report["cracked"] is False


def test_crack_rsa_key_uses_second_n_for_common_factor():
    """أوليات كبيرة (40 رقم) عشان Direct Factorization ما تنجح أول"""
    import sympy
    shared_p = sympy.randprime(10**40, 10**41)
    q1 = sympy.randprime(10**40, 10**41)
    q2 = sympy.randprime(10**40, 10**41)
    n1, n2 = shared_p * q1, shared_p * q2

    report = crack_rsa_key(n1, e=65537, second_n=n2)
    assert report["cracked"] is True
    assert report["winning_attack"] == "Common Factor (GCD)"
    assert report["p"] == shared_p or report["q"] == shared_p
