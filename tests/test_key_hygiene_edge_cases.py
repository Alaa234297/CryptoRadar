from m6_ui.v2_extensions import check_shared_primes


def test_shared_primes_detects_exact_duplicate_modulus():
    n = 10007 * 10009
    res = check_shared_primes([n, n])
    assert res["vulnerable"] is True
    assert len(res["collisions"]) == 1
    assert res["collisions"][0]["collision_type"] == "duplicate_modulus"
    assert res["collisions"][0]["shared_factor_bits"] == n.bit_length()


def test_shared_primes_detects_shared_prime_factor_and_type():
    p, q, r = 10007, 10009, 10037
    res = check_shared_primes([p * q, p * r])
    assert res["vulnerable"] is True
    assert len(res["collisions"]) == 1
    assert res["collisions"][0]["collision_type"] == "shared_prime_factor"
    assert res["collisions"][0]["shared_factor_bits"] == p.bit_length()


def test_shared_primes_coprime_and_degenerate_inputs_safe():
    res = check_shared_primes([10007 * 10009, 10037 * 10039, 1, 0])
    assert res["vulnerable"] is False
