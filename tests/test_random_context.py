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
    "word = random.choice(['a', 'b'])\n",
])
def test_other_random_is_info(code):
    assert severities(code) == ["INFO"]
