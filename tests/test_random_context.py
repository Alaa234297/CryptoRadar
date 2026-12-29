import pytest
from m1_discover.ast_engine import scan_python_source_ast


def severities(code):
    result = scan_python_source_ast("import random\n" + code, "test.py")
    return [f["severity"] for f in result["findings"] if f.get("cwe") == "CWE-338"]


@pytest.mark.parametrize("code", [
    "token = random.randint(0, 999999)\n",
    "def generate_otp():\n    return random.randint(1000, 9999)\n",
    "n = random.getrandbits(64)\nsession_id = str(n)\n",
    "password = ''.join(random.choice('abc') for _ in range(8))\n",
    "data = {'api_key': random.random()}\n",
])
def test_sensitive_random_stays_medium(code):
    assert severities(code) == ["MEDIUM"]


@pytest.mark.parametrize("code", [
    "jitter = random.uniform(0, 1)\n",
    "def backoff():\n    return random.random() * 2\n",
])
def test_other_random_is_info(code):
    assert severities(code) == ["INFO"]


@pytest.mark.parametrize("code, expected", [
    ("def f1():\n    x = random.randint(1, 10)\ndef f2(x):\n    token = x\n", "LOW"),
    ("h = {'X-CSRF-Token': str(random.randint(1000, 9999))}\n", "MEDIUM"),
    ("from random import randint\ntoken = randint(1000, 9999)\n", "MEDIUM"),
    ("rng = random.Random()\ntoken = rng.randint(1000, 9999)\n", "MEDIUM"),
    ("token = get_user(limit=random.randint(1, 10))\n", "LOW"),
    ("resp.set_cookie('session', str(random.random()))\n", "MEDIUM"),
])
def test_review_cases(code, expected):
    assert severities(code) == [expected]


def test_unknown_purpose_is_low():
    assert severities("word = random.choice(['a', 'b'])\n") == ["LOW"]
