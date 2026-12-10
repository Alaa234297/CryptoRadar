from pathlib import Path
from fastapi.testclient import TestClient

from m6_ui.app import app
from scanner_cli import scan_repository, to_sarif

client = TestClient(app)


def test_scanner_cli_ast_and_sarif():
    findings = scan_repository(Path("."))
    assert isinstance(findings, list)
    assert len(findings) >= 1
    sarif = to_sarif(findings)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(findings)


def test_original_ui_and_quantum_arena_routes():
    r_home = client.get("/")
    assert r_home.status_code == 200
    assert "/v2/quantum-arena" in r_home.text

    r_arena = client.get("/v2/quantum-arena")
    assert r_arena.status_code == 200
    assert "QUANTUM-QPU" in r_arena.text

    r_static = client.get("/static/three.min.js")
    assert r_static.status_code == 200
    assert len(r_static.content) > 100000


def test_quantum_arena_red_and_blue_team_workflow():
    sid = "pytest_session_01"
    st = client.post(f"/api/v2/quantum-arena/init?session_id={sid}").json()
    assert st["nodes"]["EMP-WORKSTATION-04"]["status"] == "VULNERABLE"

    # Red Team compromises employee workstation
    atk = client.post(
        f"/api/v2/quantum-arena/red-team/attack?session_id={sid}",
        json={"node_id": "EMP-WORKSTATION-04"},
    ).json()
    assert atk["outcome"]["result"] == "COMPROMISED"
    assert atk["state"]["employee"]["shell_unlocked"] is True

    # Post-exploitation shell decrypts SWIFT secret
    sh = client.post(
        f"/api/v2/quantum-arena/workstation/exec?session_id={sid}",
        json={"command": "decrypt swift_credentials.enc"},
    ).json()
    assert sh["ok"] is True
    assert "SWIFT-PIN-" in sh["output"]

    # Blue Team migrates entire bank to NIST ML-KEM-768 + ML-DSA-65
    rem = client.post(
        f"/api/v2/quantum-arena/blue-team/remediate?session_id={sid}",
        json={},
    ).json()
    for node in rem["state"]["nodes"].values():
        assert node["status"] == "PQC_FORTIFIED"
        assert "ML-KEM-768" in node["algorithm"]
    assert rem["state"]["employee"]["shell_unlocked"] is False


def test_symbol_aware_ast_aliases_and_no_pqc_false_positives(tmp_path: Path):
    (tmp_path / "aliased.py").write_text(
        "import hashlib as h\n"
        "from cryptography.hazmat.primitives.asymmetric import rsa as r\n"
        "k = r.generate_private_key(65537, 2048)\n"
        "d1 = h.md5(b'a').hexdigest()\n"
        "d2 = h.new('sha1', b'b').hexdigest()\n",
        encoding="utf-8",
    )
    (tmp_path / "safe_pqc.py").write_text(
        '"""Policy: legacy RSA and MD5 are forbidden."""\n'
        "import oqs\n"
        "sig = oqs.Signature('ML-DSA-65')\n",
        encoding="utf-8",
    )
    findings = scan_repository(tmp_path)
    flagged_files = {f["file"] for f in findings}
    assert "aliased.py" in flagged_files
    assert "safe_pqc.py" not in flagged_files
    assert len([f for f in findings if f["file"] == "aliased.py"]) == 3
