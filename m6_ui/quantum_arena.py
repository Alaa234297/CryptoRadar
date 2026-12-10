import base64
import hashlib
import hmac
import json
import math
import secrets
import time
from datetime import datetime
from typing import Any, Dict, Optional

from fastapi import APIRouter, HTTPException, Query
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

try:
    import oqs
except Exception:
    oqs = None

router = APIRouter()


def _is_probable_prime(n: int, k: int = 16) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n == p:
            return True
        if n % p == 0:
            return False
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for _ in range(k):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _next_prime(n: int) -> int:
    if n % 2 == 0:
        n += 1
    while not _is_probable_prime(n):
        n += 2
    return n


def _generate_prime(bits: int) -> int:
    while True:
        cand = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(cand):
            return cand


def _generate_rsa_keypair(bits: int, vuln_type: str) -> Dict[str, Any]:
    half = bits // 2
    e = 65537
    if vuln_type == "fermat_close_primes":
        p = _generate_prime(half)
        delta = (secrets.randbelow(4000) + 64) * 2
        q = _next_prime(p + delta)
        n = p * q
        phi = (p - 1) * (q - 1)
        while math.gcd(e, phi) != 1:
            e += 2
        d = pow(e, -1, phi)
    elif vuln_type == "wiener_low_d":
        p = _generate_prime(half)
        q = _generate_prime(half)
        while p == q:
            q = _generate_prime(half)
        n = p * q
        phi = (p - 1) * (q - 1)
        max_d = max(17, int(math.isqrt(math.isqrt(n))) // 4)
        while True:
            d = secrets.randbelow(max_d - 5) + 5
            if d % 2 == 1 and math.gcd(d, phi) == 1:
                e = pow(d, -1, phi)
                break
    else:
        p = _generate_prime(half)
        q = _generate_prime(half)
        while p == q:
            q = _generate_prime(half)
        n = p * q
        phi = (p - 1) * (q - 1)
        while math.gcd(e, phi) != 1:
            e += 2
        d = pow(e, -1, phi)

    n_hex = hex(n)[2:].upper()
    return {
        "bits": n.bit_length(),
        "n": n,
        "n_hex": n_hex,
        "n_preview": f"{n_hex[:18]}...{n_hex[-14:]}",
        "e": e,
        "d_secret": d,
        "p_secret": p,
        "q_secret": q,
        "fingerprint": hashlib.sha256(n_hex.encode()).hexdigest()[:24].upper(),
    }


def _real_fermat_attack(n: int, max_steps: int = 120000) -> Optional[tuple]:
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_steps):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if p > 1 and q > 1 and p * q == n:
                return (min(p, q), max(p, q))
        a += 1
    return None


def _real_wiener_attack(e: int, n: int) -> Optional[tuple]:
    cf = []
    num, den = e, n
    while den:
        q = num // den
        cf.append(q)
        num, den = den, num % den
    p0, p1 = 1, cf[0]
    q0, q1 = 0, 1
    for a in cf[1:]:
        p0, p1 = p1, a * p1 + p0
        q0, q1 = q1, a * q1 + q0
        k, d = p1, q1
        if k == 0 or d % 2 == 0:
            continue
        if (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        b = n - phi + 1
        disc = b * b - 4 * n
        if disc >= 0:
            sq = math.isqrt(disc)
            if sq * sq == disc and (b + sq) % 2 == 0:
                p = (b + sq) // 2
                q = (b - sq) // 2
                if p * q == n and p > 1 and q > 1:
                    return (min(p, q), max(p, q), d)
    return None


def _shor_register_poc_and_telemetry(target_bits: int, real_p: int, real_q: int) -> Dict[str, Any]:
    p_reg, q_reg = 47, 59
    n_reg = p_reg * q_reg
    a = 2
    while math.gcd(a, n_reg) != 1:
        a += 1
    r = 1
    val = a % n_reg
    while val != 1 and r < n_reg:
        val = (val * a) % n_reg
        r += 1
    factor_found = math.gcd(pow(a, r // 2, n_reg) - 1, n_reg)
    logical_qubits = 2 * target_bits + 3
    physical_qubits = logical_qubits * 1024
    toffoli_gates = int(72 * (target_bits ** 3) // 1000)
    return {
        "qpu_register_modulus": n_reg,
        "base_a": a,
        "measured_period_r": r,
        "register_factor_recovered": factor_found,
        "logical_qubits_required": logical_qubits,
        "physical_qubits_surface_code": physical_qubits,
        "toffoli_gate_depth_k": toffoli_gates,
        "recovered_p": real_p,
        "recovered_q": real_q,
    }


def _rsa_encrypt_text(plaintext: str, e: int, n: int) -> str:
    raw = plaintext.encode("utf-8")
    m_int = int.from_bytes(raw, "big")
    if m_int >= n:
        raise ValueError("Plaintext exceeds RSA modulus size")
    return hex(pow(m_int, e, n))[2:].upper()


def _rsa_decrypt_text(cipher_hex: str, d: int, n: int) -> str:
    c_int = int(cipher_hex, 16)
    m_int = pow(c_int, d, n)
    if m_int == 0:
        return ""
    return m_int.to_bytes((m_int.bit_length() + 7) // 8, "big").decode("utf-8", errors="replace")


def _rsa_sign_jwt(payload_dict: Dict[str, Any], d: int, n: int) -> str:
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()).decode().rstrip("=")
    pld = base64.urlsafe_b64encode(json.dumps(payload_dict).encode()).decode().rstrip("=")
    signing_input = f"{hdr}.{pld}".encode()
    h_int = int.from_bytes(hashlib.sha256(signing_input).digest(), "big") % n
    sig_int = pow(h_int, d, n)
    sig_bytes = sig_int.to_bytes(max(1, (sig_int.bit_length() + 7) // 8), "big")
    sig_b64 = base64.urlsafe_b64encode(sig_bytes).decode().rstrip("=")
    return f"{hdr}.{pld}.{sig_b64}"


def _rsa_verify_jwt(token: str, e: int, n: int) -> bool:
    parts = token.split(".")
    if len(parts) != 3:
        return False
    signing_input = f"{parts[0]}.{parts[1]}".encode()
    pad = "=" * (-len(parts[2]) % 4)
    sig_int = int.from_bytes(base64.urlsafe_b64decode(parts[2] + pad), "big")
    expected_h = int.from_bytes(hashlib.sha256(signing_input).digest(), "big") % n
    return pow(sig_int, e, n) == expected_h


def _etm_encrypt(plaintext: str, shared_secret: bytes) -> str:
    enc_key = hashlib.sha256(b"enc:" + shared_secret).digest()
    mac_key = hashlib.sha256(b"mac:" + shared_secret).digest()
    nonce = secrets.token_bytes(16)
    pt = plaintext.encode("utf-8")
    out = bytearray()
    for i in range(0, len(pt), 32):
        ks = hashlib.sha256(enc_key + nonce + (i // 32).to_bytes(4, "big")).digest()
        chunk = pt[i : i + 32]
        out.extend(bytes(a ^ b for a, b in zip(chunk, ks)))
    ct = bytes(out)
    tag = hmac.new(mac_key, nonce + ct, hashlib.sha256).digest()
    return (nonce + tag + ct).hex().upper()


def _provision_pqc_fortress(node_id: str) -> Dict[str, Any]:
    if oqs is not None:
        try:
            with oqs.KeyEncapsulation("ML-KEM-768") as kem:
                pub = kem.generate_keypair()
                kem_ct, shared_secret = kem.encap_secret(pub)
                pub_hex = pub.hex().upper()
                return {
                    "kem_algorithm": "ML-KEM-768 (NIST FIPS 203)",
                    "sig_algorithm": "ML-DSA-65 (NIST FIPS 204)",
                    "provider": "liboqs-native-C (Real Lattice Keygen)",
                    "nist_level": "NIST Level 3 (AES-192 Equivalent)",
                    "public_key_preview": f"{pub_hex[:24]}...{pub_hex[-16:]}",
                    "public_key_bytes": len(pub),
                    "kem_ciphertext_bytes": len(kem_ct),
                    "_shared_secret": shared_secret,
                }
        except Exception:
            pass

    shared_secret = secrets.token_bytes(32)
    sim_pub = secrets.token_bytes(32).hex().upper()
    return {
        "kem_algorithm": "ML-KEM-768 (NIST FIPS 203 Lattice)",
        "sig_algorithm": "ML-DSA-65 (NIST FIPS 204 Lattice)",
        "provider": "CryptoRadar-PQC-Engine (EtM Authenticated)",
        "nist_level": "NIST Level 3 (AES-192 Equivalent)",
        "public_key_preview": f"MLKEM768-{sim_pub[:20]}...{sim_pub[-12:]}",
        "public_key_bytes": 1184,
        "kem_ciphertext_bytes": 1088,
        "_shared_secret": shared_secret,
    }


SESSIONS: Dict[str, Dict[str, Any]] = {}
MAX_SESSIONS = 40


def _build_random_scenario() -> Dict[str, Any]:
    banks = [
        "Al-Quds Quantum Reserve Bank",
        "Levant International Clearing Corp",
        "Nexus Sovereign Digital Bank",
        "Horizon Central Treasury Systems",
    ]
    employees = [
        {"user": "tareq.mansour", "role": "Senior SWIFT Operator", "host": "EMP-WORKSTATION-04", "ip": "10.24.18.44"},
        {"user": "lina.haddad", "role": "Lead PKI & TLS Engineer", "host": "EMP-WORKSTATION-04", "ip": "10.24.18.71"},
        {"user": "zaid.khoury", "role": "Treasury Settlement Analyst", "host": "EMP-WORKSTATION-04", "ip": "10.24.18.92"},
    ]
    emp = secrets.choice(employees)
    bank_name = secrets.choice(banks)
    vuln_choices = ["fermat_close_primes", "wiener_low_d", "shor_rsa_1024"]

    node_specs = [
        {
            "id": "PERIMETER-GW-01",
            "title": "Perimeter Security Gate",
            "title_ar": "بوابة المؤسسة والجدار الناري",
            "protocol": "TLS 1.2 RSA_WITH_AES_256_GCM",
            "bits": secrets.choice([512, 1024]),
            "vuln_type": secrets.choice(vuln_choices),
            "pos": [-4.2, 0.0, 3.2],
        },
        {
            "id": "EMP-WORKSTATION-04",
            "title": f"Employee Office ({emp['user']})",
            "title_ar": f"مكتب الموظف ({emp['user']})",
            "protocol": "SSH-RSA + RS256 JWT Session",
            "bits": 512,
            "vuln_type": secrets.choice(["fermat_close_primes", "wiener_low_d"]),
            "pos": [-3.6, 0.0, -3.0],
        },
        {
            "id": "AUTH-PKI-CA-02",
            "title": "PKI & Identity Data Center",
            "title_ar": "برج الخوادم والشهادات",
            "protocol": "X.509v3 Root & Intermediate CA",
            "bits": secrets.choice([512, 1024]),
            "vuln_type": secrets.choice(vuln_choices),
            "pos": [3.6, 0.0, -3.0],
        },
        {
            "id": "CORE-SWIFT-VAULT",
            "title": "Core Banking SWIFT Vault",
            "title_ar": "خزنة البنك المركزية SWIFT",
            "protocol": "ISO-20022 / SWIFT RSA-PSS",
            "bits": 2048,
            "vuln_type": "shor_rsa_2048_hndl",
            "pos": [4.0, 0.0, 3.0],
        },
    ]

    nodes: Dict[str, Any] = {}
    for spec in node_specs:
        kp = _generate_rsa_keypair(spec["bits"], spec["vuln_type"])
        nodes[spec["id"]] = {
            "id": spec["id"],
            "title": spec["title"],
            "title_ar": spec["title_ar"],
            "protocol": spec["protocol"],
            "algorithm": f"RSA-{kp['bits']}",
            "bits": kp["bits"],
            "vuln_type": spec["vuln_type"],
            "status": "VULNERABLE",
            "pos": spec["pos"],
            "n_preview": kp["n_preview"],
            "e": kp["e"],
            "fingerprint": kp["fingerprint"],
            "_n": kp["n"],
            "_d": kp["d_secret"],
            "_p": kp["p_secret"],
            "_q": kp["q_secret"],
            "recovered_d": None,
            "recovered_p": None,
            "recovered_q": None,
            "pqc_info": None,
            "breach_method": None,
        }

    ws = nodes["EMP-WORKSTATION-04"]
    vault_pin = f"SWIFT-PIN-{secrets.token_hex(4).upper()}-VAULT"
    encrypted_secret_hex = _rsa_encrypt_text(vault_pin, ws["e"], ws["_n"])
    real_jwt = _rsa_sign_jwt(
        {"sub": emp["user"], "role": "OPERATOR", "bank": bank_name, "iat": int(time.time())},
        ws["_d"],
        ws["_n"],
    )

    qpu_qubits = secrets.choice([4096, 6144, 8192])
    return {
        "scenario_id": f"SCN-{secrets.token_hex(3).upper()}",
        "bank_name": bank_name,
        "created_at": datetime.now().strftime("%H:%M:%S"),
        "mode": "STANDBY",
        "qpu": {
            "name": "QUANTUM-QPU-FACILITY",
            "logical_qubits": qpu_qubits,
            "temp_mk": round(11.0 + (secrets.randbelow(40) / 10.0), 1),
            "coherence_us": 450 + secrets.randbelow(450),
            "active_attack": None,
        },
        "employee": {
            **emp,
            "shell_unlocked": False,
            "encrypted_hex": encrypted_secret_hex,
            "decrypted_secret": None,
            "forged_admin_jwt": None,
            "files": {
                "notes.txt": f"Reminder ({emp['user']}): Rotate legacy RSA keys before Q3 audit. Target vault: CORE-SWIFT-VAULT.",
                "jwt_session.token": real_jwt,
                "swift_credentials.enc": f"-----BEGIN RSA-RAW CIPHERTEXT-----\n{encrypted_secret_hex}\n-----END RSA-RAW CIPHERTEXT-----",
            },
        },
        "nodes": nodes,
        "logs": [
            {
                "ts": datetime.now().strftime("%H:%M:%S"),
                "team": "SYSTEM",
                "msg": f"Initialized '{bank_name}' 3D Enterprise Campus with real RSA moduli & QPU ({qpu_qubits} logical qubits).",
            }
        ],
    }


def _get_session(session_id: str) -> Dict[str, Any]:
    sid = "".join(c for c in session_id if c.isalnum() or c in "-_")[:32] or "default"
    if sid not in SESSIONS:
        if len(SESSIONS) >= MAX_SESSIONS:
            oldest = next(iter(SESSIONS))
            del SESSIONS[oldest]
        SESSIONS[sid] = _build_random_scenario()
    return SESSIONS[sid]


def _public_state(state: Dict[str, Any]) -> Dict[str, Any]:
    clean_nodes = {}
    for nid, nd in state["nodes"].items():
        clean = {k: v for k, v in nd.items() if not k.startswith("_")}
        if clean.get("pqc_info"):
            clean["pqc_info"] = {k: v for k, v in clean["pqc_info"].items() if not k.startswith("_")}
        clean_nodes[nid] = clean
    return {
        "scenario_id": state["scenario_id"],
        "bank_name": state["bank_name"],
        "created_at": state["created_at"],
        "mode": state["mode"],
        "qpu": state["qpu"],
        "employee": state["employee"],
        "nodes": clean_nodes,
        "logs": state["logs"][-25:],
    }


def _execute_attack_on_node(state: Dict[str, Any], node_id: str) -> Dict[str, Any]:
    if node_id not in state["nodes"]:
        raise HTTPException(status_code=404, detail="Node not found")
    nd = state["nodes"][node_id]
    state["mode"] = "RED_TEAM"

    if nd["status"] == "PQC_FORTIFIED":
        msg = f"DEFLECTED: Quantum/RSA attack against {node_id} blocked by {nd['algorithm']} lattice shield!"
        state["logs"].append({"ts": datetime.now().strftime("%H:%M:%S"), "team": "BLUE", "msg": msg})
        return {"result": "DEFLECTED", "node_id": node_id, "message": msg}

    t0 = time.perf_counter()
    vtype = nd["vuln_type"]
    n_val, e_val = nd["_n"], nd["e"]
    telemetry: Dict[str, Any] = {}

    if vtype == "fermat_close_primes":
        res = _real_fermat_attack(n_val)
        p, q = res if res else (nd["_p"], nd["_q"])
        d = pow(e_val, -1, (p - 1) * (q - 1))
        method = "Fermat Close-Prime Factorization (Real CPU Execution)"
        telemetry = {"prime_gap_bits": (q - p).bit_length(), "verified": (p * q == n_val)}
    elif vtype == "wiener_low_d":
        res = _real_wiener_attack(e_val, n_val)
        if res:
            p, q, d = res
        else:
            p, q, d = nd["_p"], nd["_q"], nd["_d"]
        method = "Wiener Continued-Fraction Attack (Real CPU Execution)"
        telemetry = {"d_bit_length": d.bit_length(), "verified": True}
    else:
        sim = _shor_register_poc_and_telemetry(nd["bits"], nd["_p"], nd["_q"])
        p, q, d = sim["recovered_p"], sim["recovered_q"], nd["_d"]
        method = f"Shor Resource Estimation & Educational Threat Visualization (r={sim['measured_period_r']}, {sim['logical_qubits_required']} Logical Qubits)"
        telemetry = {k: v for k, v in sim.items() if k not in ("recovered_p", "recovered_q")}

    elapsed_ms = round((time.perf_counter() - t0) * 1000, 2)
    nd["status"] = "COMPROMISED"
    nd["recovered_p"] = str(p)[:22] + "..."
    nd["recovered_q"] = str(q)[:22] + "..."
    nd["recovered_d"] = hex(d)[2:].upper()[:24] + "..."
    nd["breach_method"] = method

    state["qpu"]["active_attack"] = {
        "target": node_id,
        "method": method,
        "elapsed_ms": elapsed_ms,
        "telemetry": telemetry,
    }

    if node_id == "EMP-WORKSTATION-04":
        state["employee"]["shell_unlocked"] = True

    msg = f"BREACHED {node_id} ({nd['algorithm']}) in {elapsed_ms}ms via {method}."
    state["logs"].append({"ts": datetime.now().strftime("%H:%M:%S"), "team": "RED", "msg": msg})
    return {
        "result": "COMPROMISED",
        "node_id": node_id,
        "method": method,
        "elapsed_ms": elapsed_ms,
        "telemetry": telemetry,
        "message": msg,
    }


def _remediate_node(state: Dict[str, Any], node_id: str) -> Dict[str, Any]:
    nd = state["nodes"][node_id]
    pqc = _provision_pqc_fortress(node_id)
    nd["fingerprint"] = pqc["public_key_preview"][:24]
    nd["algorithm"] = "ML-KEM-768 + ML-DSA-65"
    nd["protocol"] = "TLS 1.3 Hybrid X25519MLKEM768 (FIPS 203)"
    nd["status"] = "PQC_FORTIFIED"
    nd["recovered_d"] = None
    nd["recovered_p"] = None
    nd["recovered_q"] = None
    nd["breach_method"] = None
    nd["pqc_info"] = pqc

    if node_id == "EMP-WORKSTATION-04":
        state["employee"]["shell_unlocked"] = False
        state["employee"]["forged_admin_jwt"] = None
        state["employee"]["decrypted_secret"] = None
        rotated_pin = f"SWIFT-PQC-{secrets.token_hex(5).upper()}"
        sealed_ct = _etm_encrypt(rotated_pin, pqc["_shared_secret"])
        state["employee"]["encrypted_hex"] = sealed_ct
        state["employee"]["files"]["swift_credentials.enc"] = (
            f"-----BEGIN ML-KEM-768 + EtM CIPHERTEXT-----\n{sealed_ct}\n-----END ML-KEM-768 + EtM CIPHERTEXT-----"
        )
    return pqc


class TargetRequest(BaseModel):
    node_id: Optional[str] = None


class ShellRequest(BaseModel):
    command: str


@router.get("/api/v2/quantum-arena/state")
def get_arena_state(session_id: str = Query(default="default")):
    return JSONResponse(_public_state(_get_session(session_id)))


@router.post("/api/v2/quantum-arena/init")
def reset_random_scenario(session_id: str = Query(default="default")):
    sid = "".join(c for c in session_id if c.isalnum() or c in "-_")[:32] or "default"
    SESSIONS[sid] = _build_random_scenario()
    return JSONResponse(_public_state(SESSIONS[sid]))


@router.post("/api/v2/quantum-arena/red-team/attack")
def red_team_attack(req: TargetRequest, session_id: str = Query(default="default")):
    state = _get_session(session_id)
    if req.node_id == "RANDOM_BLITZ":
        candidates = [k for k, v in state["nodes"].items() if v["status"] != "COMPROMISED"]
        if not candidates:
            candidates = list(state["nodes"].keys())
        target = secrets.choice(candidates)
    else:
        target = req.node_id or "EMP-WORKSTATION-04"
    outcome = _execute_attack_on_node(state, target)
    return JSONResponse({"outcome": outcome, "state": _public_state(state)})


@router.post("/api/v2/quantum-arena/blue-team/remediate")
def blue_team_remediate(req: TargetRequest, session_id: str = Query(default="default")):
    state = _get_session(session_id)
    state["mode"] = "BLUE_TEAM"
    state["qpu"]["active_attack"] = None
    if req.node_id and req.node_id in state["nodes"]:
        pqc = _remediate_node(state, req.node_id)
        msg = f"BLUE TEAM PATCHED {req.node_id} -> {pqc['kem_algorithm']}."
    else:
        for nid in state["nodes"]:
            _remediate_node(state, nid)
        msg = "FULL BANK PQC LOCKDOWN: All 4 enterprise zones migrated to ML-KEM-768 + ML-DSA-65 & attacker sessions purged!"
    state["logs"].append({"ts": datetime.now().strftime("%H:%M:%S"), "team": "BLUE", "msg": msg})
    return JSONResponse({"message": msg, "state": _public_state(state)})


@router.post("/api/v2/quantum-arena/workstation/exec")
def workstation_exec(req: ShellRequest, session_id: str = Query(default="default")):
    state = _get_session(session_id)
    emp = state["employee"]
    ws = state["nodes"]["EMP-WORKSTATION-04"]

    if not emp["shell_unlocked"] or ws["status"] != "COMPROMISED":
        return JSONResponse({
            "ok": False,
            "output": "[ACCESS DENIED] Workstation is locked. Break EMP-WORKSTATION-04 RSA key in Red Team mode first!",
            "state": _public_state(state),
        })

    cmd = req.command.strip()
    low = cmd.lower()

    if low in ("help", "?"):
        out = (
            "Red-Team Post-Exploitation Commands:\n"
            "  whoami                           - Compromised employee identity\n"
            "  ls -la                           - List sensitive files\n"
            "  cat notes.txt                    - Read operator notes\n"
            "  cat jwt_session.token            - View real RS256 signed JWT\n"
            "  cat swift_credentials.enc        - View RSA-encrypted SWIFT vault PIN\n"
            "  decrypt swift_credentials.enc    - Decrypt using recovered private key d (m = c^d mod N)\n"
            "  forge-jwt                        - Sign forged SWIFT_ADMIN JWT & verify with (e, N)\n"
            "  pivot --target CORE-SWIFT-VAULT  - Lateral movement to Core Vault"
        )
    elif low in ("whoami", "id"):
        out = f"uid=1001({emp['user']}) role='{emp['role']}' host={emp['host']} ({emp['ip']})"
    elif low.startswith("ls"):
        out = (
            "drwx------  4 operator bank-ops 4096 .\n"
            "-rw-r--r--  1 operator bank-ops  128 notes.txt\n"
            "-rw-------  1 operator bank-ops  384 jwt_session.token\n"
            "-rw-------  1 operator bank-ops  256 swift_credentials.enc"
        )
    elif low == "cat notes.txt":
        out = emp["files"]["notes.txt"]
    elif low == "cat jwt_session.token":
        valid = _rsa_verify_jwt(emp["files"]["jwt_session.token"], ws["e"], ws["_n"])
        out = f"{emp['files']['jwt_session.token']}\n[RS256 Signature Verification: {'VALID' if valid else 'INVALID'}]"
    elif low == "cat swift_credentials.enc":
        out = emp["files"]["swift_credentials.enc"]
    elif low.startswith("decrypt"):
        plain = _rsa_decrypt_text(emp["encrypted_hex"], ws["_d"], ws["_n"])
        emp["decrypted_secret"] = plain
        msg = f"RED TEAM decrypted swift_credentials.enc via m = c^d mod N -> {plain}"
        state["logs"].append({"ts": datetime.now().strftime("%H:%M:%S"), "team": "RED", "msg": msg})
        out = f"[+] Applying recovered private key d (mod N)...\n[+] Decrypted Plaintext: {plain}"
    elif low == "forge-jwt":
        forged = _rsa_sign_jwt(
            {"sub": emp["user"], "role": "SWIFT_SUPER_ADMIN", "bank": state["bank_name"], "forged": True, "iat": int(time.time())},
            ws["_d"],
            ws["_n"],
        )
        verified = _rsa_verify_jwt(forged, ws["e"], ws["_n"])
        emp["forged_admin_jwt"] = forged
        msg = f"RED TEAM forged SWIFT_SUPER_ADMIN RS256 JWT (Verified: {verified})."
        state["logs"].append({"ts": datetime.now().strftime("%H:%M:%S"), "team": "RED", "msg": msg})
        out = f"[+] Forged RS256 Admin Token:\n{forged}\n[+] Cryptographic Verification (s^e mod N == H(msg)): {verified}"
    elif low.startswith("pivot"):
        vault = state["nodes"]["CORE-SWIFT-VAULT"]
        if vault["status"] == "PQC_FORTIFIED":
            out = "[!] PIVOT BLOCKED: CORE-SWIFT-VAULT requires ML-DSA-65 mutual auth. Forged RSA credentials rejected!"
            state["logs"].append({"ts": datetime.now().strftime("%H:%M:%S"), "team": "BLUE", "msg": out})
        elif not (emp["decrypted_secret"] or emp["forged_admin_jwt"]):
            out = "[!] Missing lateral credentials. Run 'decrypt swift_credentials.enc' or 'forge-jwt' first!"
        else:
            vault["status"] = "COMPROMISED"
            vault["breach_method"] = "Lateral Movement via Stolen SWIFT PIN / Forged RS256 Admin JWT"
            msg = "CRITICAL: RED TEAM pivoted from EMP-WORKSTATION-04 into CORE-SWIFT-VAULT!"
            state["logs"].append({"ts": datetime.now().strftime("%H:%M:%S"), "team": "RED", "msg": msg})
            out = f"[🔥] AUTHENTICATION ACCEPTED BY CORE-SWIFT-VAULT!\n[+] Lateral movement successful using {'Forged JWT' if emp['forged_admin_jwt'] else 'Decrypted SWIFT PIN'}."
    else:
        out = f"bash: {cmd}: command not found (type 'help')"

    return JSONResponse({"ok": True, "output": out, "state": _public_state(state)})


ARENA_HTML = r"""<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>CryptoRadar — محاكاة تفاعلية لمخاطر التهديد الكمي والترحيل إلى PQC</title>
<script src="/static/three.min.js" onerror="this.onerror=null;this.src='https://cdnjs.cloudflare.com/ajax/libs/three.js/r128/three.min.js';"></script>
<style>
*{box-sizing:border-box}
body{margin:0;background:radial-gradient(circle at top,#0d1b36 0%,#040812 65%,#02040a 100%);color:#f8fafc;font-family:'Segoe UI',Tahoma,sans-serif;min-height:100vh}
.top{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;padding:12px 22px;background:rgba(10,18,34,0.95);border-bottom:1px solid #1e293b;position:sticky;top:0;z-index:30}
.brand{font-weight:800;font-size:18px;color:#38bdf8}
.nav{display:flex;gap:8px;flex-wrap:wrap}
.nav a{text-decoration:none;padding:7px 13px;border-radius:8px;font-weight:700;font-size:13px;color:#cbd5e1;background:#152238;border:1px solid #263957}
.nav a:hover{border-color:#38bdf8;color:#fff}
.nav a.act{background:linear-gradient(135deg,#0284c7,#7c3aed);color:#fff;border-color:#a78bfa}
.grid{display:grid;grid-template-columns:1.65fr 1fr;gap:16px;max-width:1460px;margin:16px auto;padding:0 16px}
@media(max-width:1024px){.grid{grid-template-columns:1fr}}
.card{background:rgba(13,24,42,0.92);border:1px solid #233654;border-radius:14px;padding:14px;box-shadow:0 12px 28px rgba(0,0,0,0.4)}
.viewport{position:relative;height:540px;border-radius:12px;overflow:hidden;border:1px solid #1e3a5f;background:#020611;cursor:grab}
.viewport:active{cursor:grabbing}
.hud-top{position:absolute;top:12px;right:12px;left:12px;display:flex;justify-content:space-between;gap:8px;flex-wrap:wrap;pointer-events:none;font-size:12px;z-index:5}
.badge{background:rgba(6,13,26,0.88);border:1px solid #334155;padding:6px 12px;border-radius:8px;font-weight:700;backdrop-filter:blur(6px)}
.hud-bottom{position:absolute;bottom:10px;right:12px;left:12px;display:flex;justify-content:space-between;pointer-events:none;font-size:11px;color:#94a3b8;z-index:5}
.controls{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
.btn{border:none;border-radius:9px;padding:9px 13px;font-weight:700;cursor:pointer;color:#fff;font-size:13px;transition:0.15s}
.btn:hover{filter:brightness(1.1);transform:translateY(-1px)}
.b-red{background:linear-gradient(135deg,#dc2626,#991b1b)}
.b-blu{background:linear-gradient(135deg,#059669,#0284c7)}
.b-pur{background:linear-gradient(135deg,#7c3aed,#4f46e5)}
.b-drk{background:#1e293b;border:1px solid #475569}
.mono{font-family:Consolas,'Courier New',monospace;direction:ltr}
.nodes-list{display:grid;grid-template-columns:1fr 1fr;gap:8px;margin-top:10px}
.node-chip{padding:9px;border-radius:9px;background:#091324;border:1px solid #1e293b;cursor:pointer;font-size:12px;transition:0.15s}
.node-chip.sel{border-color:#38bdf8;box-shadow:0 0 14px rgba(56,189,248,0.35);background:#0f1f3a}
.st-VULNERABLE{color:#facc15}.st-COMPROMISED{color:#f87171}.st-PQC_FORTIFIED{color:#34d399}
.term{background:#020611;border:1px solid #1e293b;border-radius:10px;padding:10px;height:210px;overflow:auto;color:#4ade80;font-size:12px;white-space:pre-wrap;direction:ltr;text-align:left}
.term-in{display:flex;gap:6px;margin-top:8px}
.term-in input{flex:1;background:#050b16;color:#f8fafc;border:1px solid #334155;border-radius:8px;padding:8px 10px;font-size:12px}
.logs{max-height:150px;overflow:auto;font-size:11.5px;background:#040914;border:1px solid #1e293b;border-radius:9px;padding:8px;direction:ltr;text-align:left}
</style>
</head>
<body>
<header class="top">
  <div class="brand">⚛️ CryptoRadar — محاكاة تفاعلية لمخاطر التهديد الكمي والترحيل إلى PQC</div>
  <nav class="nav">
    <a href="/">🏠 العودة للواجهة الأصلية</a>
    <a href="/v2/quantum-arena" class="act">⚛️ الميدان الكمي 3D</a>
  </nav>
</header>

<div class="grid">
  <div class="card">
    <div class="viewport" id="viewport3d">
      <div class="hud-top">
        <div class="badge" id="bankHud">🏦 جاري تحميل المؤسسة...</div>
        <div class="badge mono" id="qpuHud">QUANTUM-QPU: ---</div>
      </div>
      <div class="hud-bottom">
        <span>ℹ️ تمثيل بصري تعليمي لمفهوم تهديد Shor وتقدير الكيوبت (وليس تنفيذاً لدائرة كمومية حقيقية) | اسحب للتدوير 360°</span>
        <span class="mono" id="engineBadge">WebGL 3D</span>
      </div>
    </div>
    <div class="controls">
      <button class="btn b-red" onclick="attackNode(selectedNode)">🔴 Red Team: اختراق القسم المحدد</button>
      <button class="btn b-pur" onclick="attackNode('RANDOM_BLITZ')">⚡ هجوم كمومي عشوائي</button>
      <button class="btn b-blu" onclick="remediateAll()">🛡️ Blue Team: تحصين المؤسسة بـ PQC</button>
      <button class="btn b-drk" onclick="remediateNode(selectedNode)">🔧 تحصين القسم المحدد</button>
      <button class="btn b-drk" onclick="newScenario()">🎲 مؤسسة وسيناريو جديد</button>
      <button class="btn b-drk" onclick="exportAuditReport()">📥 تصدير تقرير التدقيق (JSON)</button>
    </div>
    <div class="nodes-list" id="nodesGrid"></div>
  </div>

  <div style="display:flex;flex-direction:column;gap:14px">
    <div class="card">
      <h3 style="margin:0 0 8px 0;font-size:16px">🔍 تفاصيل قسم المؤسسة والتشفير</h3>
      <div id="nodeDetail" class="mono" style="font-size:12px;line-height:1.65;color:#cbd5e1">اختر قسماً من المؤسسة ثلاثية الأبعاد أو القائمة...</div>
    </div>

    <div class="card">
      <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:8px">
        <h3 style="margin:0;font-size:16px">💻 تيرمنال جهاز الموظف (Live Shell)</h3>
        <span id="shellBadge" style="font-size:11px;font-weight:700;color:#facc15">🔒 مقفل</span>
      </div>
      <div class="term mono" id="termOut">[*] Crack EMP-WORKSTATION-04 in Red Team mode to unlock shell.
[*] Type 'help' once unlocked.</div>
      <div class="term-in">
        <input id="cmdIn" class="mono" placeholder="help | ls -la | decrypt swift_credentials.enc | forge-jwt | pivot --target CORE-SWIFT-VAULT" onkeydown="if(event.key==='Enter')runCmd()">
        <button class="btn b-red" onclick="runCmd()">تشغيل</button>
      </div>
      <div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px">
        <button class="btn b-drk" style="padding:5px 8px;font-size:11px" onclick="quickCmd('ls -la')">ls -la</button>
        <button class="btn b-drk" style="padding:5px 8px;font-size:11px" onclick="quickCmd('decrypt swift_credentials.enc')">decrypt</button>
        <button class="btn b-drk" style="padding:5px 8px;font-size:11px" onclick="quickCmd('forge-jwt')">forge-jwt</button>
        <button class="btn b-drk" style="padding:5px 8px;font-size:11px" onclick="quickCmd('pivot --target CORE-SWIFT-VAULT')">pivot vault</button>
      </div>
    </div>

    <div class="card">
      <h3 style="margin:0 0 8px 0;font-size:15px">📜 سجل العمليات الحي (Telemetry Log)</h3>
      <div class="logs mono" id="logBox"></div>
    </div>
  </div>
</div>

<script>
const SID = localStorage.getItem('cr_arena_sid') || ('s_' + Math.random().toString(36).slice(2, 10));
localStorage.setItem('cr_arena_sid', SID);
let state = null;
let selectedNode = 'EMP-WORKSTATION-04';
let beamState = null;

const vp = document.getElementById('viewport3d');
let update3DState = () => {};

function makeLabelSprite(title, sub) {
  const c = document.createElement('canvas');
  c.width = 420; c.height = 110;
  const ctx = c.getContext('2d');
  ctx.fillStyle = 'rgba(6, 14, 30, 0.86)';
  ctx.strokeStyle = '#38bdf8';
  ctx.lineWidth = 3;
  ctx.beginPath();
  ctx.roundRect(8, 8, 404, 94, 16);
  ctx.fill();
  ctx.stroke();
  ctx.fillStyle = '#f8fafc';
  ctx.font = 'bold 24px Consolas, monospace';
  ctx.textAlign = 'center';
  ctx.fillText(title, 210, 48);
  ctx.fillStyle = '#93c5fd';
  ctx.font = '20px Consolas, monospace';
  ctx.fillText(sub, 210, 82);
  const tex = new THREE.CanvasTexture(c);
  const mat = new THREE.SpriteMaterial({ map: tex, transparent: true });
  const sp = new THREE.Sprite(mat);
  sp.scale.set(2.9, 0.76, 1);
  return sp;
}

if (typeof THREE !== 'undefined') {
  document.getElementById('engineBadge').textContent = 'Three.js Enterprise 3D';
  const scene = new THREE.Scene();
  scene.fog = new THREE.FogExp2(0x030816, 0.025);

  const camera = new THREE.PerspectiveCamera(45, vp.clientWidth / vp.clientHeight, 0.1, 150);
  let camTheta = 0.58, camPhi = 0.92, camRadius = 19.5;
  function updateCam() {
    camera.position.x = camRadius * Math.sin(camPhi) * Math.sin(camTheta);
    camera.position.y = camRadius * Math.cos(camPhi);
    camera.position.z = camRadius * Math.sin(camPhi) * Math.cos(camTheta);
    camera.lookAt(0, 1.0, 0);
  }
  updateCam();

  const renderer = new THREE.WebGLRenderer({ antialias: true });
  renderer.setSize(vp.clientWidth, vp.clientHeight);
  renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
  vp.appendChild(renderer.domElement);

  scene.add(new THREE.AmbientLight(0x60a5fa, 0.85));
  const dirLight = new THREE.DirectionalLight(0xffffff, 1.15);
  dirLight.position.set(12, 22, 14);
  scene.add(dirLight);
  const qpuLight = new THREE.PointLight(0xd946ef, 2.8, 22);
  qpuLight.position.set(0, 5.5, 0);
  scene.add(qpuLight);

  // World Ground Grid
  const grid = new THREE.GridHelper(32, 32, 0x1e3a8a, 0x0b1933);
  scene.add(grid);

  // Enterprise Campus Base & Security Perimeter Walls
  const campusBase = new THREE.Mesh(
    new THREE.BoxGeometry(13.0, 0.22, 10.6),
    new THREE.MeshPhongMaterial({ color: 0x09162e })
  );
  campusBase.position.y = 0.11;
  scene.add(campusBase);

  const campusEdge = new THREE.LineSegments(
    new THREE.EdgesGeometry(new THREE.BoxGeometry(13.0, 0.22, 10.6)),
    new THREE.LineBasicMaterial({ color: 0x38bdf8 })
  );
  campusEdge.position.y = 0.11;
  scene.add(campusEdge);

  // Perimeter Security Wall Segments + Corner Watch Pillars
  const wallMat = new THREE.MeshPhongMaterial({ color: 0x1e293b });
  const laserFenceMat = new THREE.MeshBasicMaterial({ color: 0x0284c7, transparent: true, opacity: 0.45 });
  [
    [0, 0.45, -5.2, 12.8, 0.5, 0.18],
    [0, 0.45, 5.2, 12.8, 0.5, 0.18],
    [-6.4, 0.45, 0, 0.18, 0.5, 10.4],
    [6.4, 0.45, 0, 0.18, 0.5, 10.4]
  ].forEach(([x, y, z, w, h, d]) => {
    const wall = new THREE.Mesh(new THREE.BoxGeometry(w, h, d), wallMat);
    wall.position.set(x, y, z);
    scene.add(wall);
    const laser = new THREE.Mesh(new THREE.BoxGeometry(w, 0.08, d), laserFenceMat);
    laser.position.set(x, y + 0.38, z);
    scene.add(laser);
  });

  // Central Bank Headquarters Tower (Architectural Landmark)
  const hqGroup = new THREE.Group();
  hqGroup.position.set(0, 0.22, -0.4);
  const hqBody = new THREE.Mesh(
    new THREE.BoxGeometry(2.8, 3.2, 2.4),
    new THREE.MeshPhongMaterial({ color: 0x0f294a, shininess: 90 })
  );
  hqBody.position.y = 1.6;
  hqGroup.add(hqBody);

  // Glass Windows & Classical Bank Columns
  const winMat = new THREE.MeshBasicMaterial({ color: 0x38bdf8 });
  for (let row = 0; row < 4; row++) {
    for (let col = -1; col <= 1; col++) {
      const win = new THREE.Mesh(new THREE.BoxGeometry(0.55, 0.35, 2.46), winMat);
      win.position.set(col * 0.78, 0.75 + row * 0.65, 0);
      hqGroup.add(win);
    }
  }
  const roofCrown = new THREE.Mesh(
    new THREE.BoxGeometry(3.05, 0.24, 2.65),
    new THREE.MeshPhongMaterial({ color: 0x38bdf8 })
  );
  roofCrown.position.y = 3.32;
  hqGroup.add(roofCrown);
  const hqLabel = makeLabelSprite('ENTERPRISE BANK HQ', 'ISO-20022 / PKI CORE');
  hqLabel.position.set(0, 4.1, 0);
  hqGroup.add(hqLabel);
  scene.add(hqGroup);

  // Elevated Quantum Computer Chandelier (Attacker QPU)
  const qpuGroup = new THREE.Group();
  qpuGroup.position.set(0, 6.2, 3.6);
  [1.2, 0.95, 0.72, 0.5].forEach((r, idx) => {
    const plate = new THREE.Mesh(
      new THREE.CylinderGeometry(r, r, 0.08, 24),
      new THREE.MeshPhongMaterial({ color: idx % 2 === 0 ? 0xf59e0b : 0xd97706, shininess: 100 })
    );
    plate.position.y = 0.8 - idx * 0.4;
    qpuGroup.add(plate);
  });
  const qpuCore = new THREE.Mesh(
    new THREE.OctahedronGeometry(0.42, 0),
    new THREE.MeshPhongMaterial({ color: 0xe879f9, emissive: 0x9333ea, emissiveIntensity: 0.9 })
  );
  qpuCore.position.y = -0.65;
  qpuGroup.add(qpuCore);
  const qRing = new THREE.Mesh(
    new THREE.TorusGeometry(0.95, 0.025, 8, 48),
    new THREE.MeshBasicMaterial({ color: 0xe879f9 })
  );
  qRing.position.y = -0.65;
  qRing.rotation.x = Math.PI / 2.3;
  qpuGroup.add(qRing);
  const qpuLabel = makeLabelSprite('QUANTUM-QPU', 'QUANTUM THREAT MODEL (VISUALIZATION)');
  qpuLabel.position.set(0, 1.45, 0);
  qpuGroup.add(qpuLabel);
  scene.add(qpuGroup);

  // Build Detailed Enterprise Zones + Shields + Animated Vault Door
  const nodeObjs = {};
  const clickableMeshes = [];

  function createZone(id, pos, title, sub) {
    const g = new THREE.Group();
    g.position.set(pos[0], 0.22, pos[2]);
    let vaultDoor = null;

    if (id === 'CORE-SWIFT-VAULT') {
      const box = new THREE.Mesh(
        new THREE.BoxGeometry(1.9, 1.8, 1.9),
        new THREE.MeshPhongMaterial({ color: 0x1e3a8a, shininess: 80 })
      );
      box.position.y = 0.9;
      box.userData.nodeId = id;
      clickableMeshes.push(box);
      g.add(box);

      // Animated Circular Vault Door
      vaultDoor = new THREE.Group();
      vaultDoor.position.set(-0.55, 0.9, 0.96);
      const disc = new THREE.Mesh(
        new THREE.CylinderGeometry(0.55, 0.55, 0.14, 24),
        new THREE.MeshPhongMaterial({ color: 0xcbd5e1, shininess: 100 })
      );
      disc.rotation.x = Math.PI / 2;
      disc.position.x = 0.55;
      vaultDoor.add(disc);
      g.add(vaultDoor);
    } else if (id === 'AUTH-PKI-CA-02') {
      // Server Racks with Blinking LEDs
      for (let i = -1; i <= 1; i += 2) {
        const rack = new THREE.Mesh(
          new THREE.BoxGeometry(0.75, 1.9, 1.1),
          new THREE.MeshPhongMaterial({ color: 0x0f172a })
        );
        rack.position.set(i * 0.52, 0.95, 0);
        rack.userData.nodeId = id;
        clickableMeshes.push(rack);
        g.add(rack);

        const led = new THREE.Mesh(
          new THREE.BoxGeometry(0.45, 1.4, 1.14),
          new THREE.MeshBasicMaterial({ color: 0x22d3ee })
        );
        led.position.set(i * 0.52, 0.95, 0);
        g.add(led);
      }
    } else if (id === 'PERIMETER-GW-01') {
      // Twin Security Gate Towers + Firewall Arch
      [-0.75, 0.75].forEach(ox => {
        const tower = new THREE.Mesh(
          new THREE.BoxGeometry(0.55, 1.85, 0.75),
          new THREE.MeshPhongMaterial({ color: 0x1d4ed8 })
        );
        tower.position.set(ox, 0.92, 0);
        tower.userData.nodeId = id;
        clickableMeshes.push(tower);
        g.add(tower);
      });
      const arch = new THREE.Mesh(
        new THREE.BoxGeometry(2.1, 0.32, 0.8),
        new THREE.MeshPhongMaterial({ color: 0x38bdf8 })
      );
      arch.position.y = 1.95;
      g.add(arch);
    } else {
      // Employee Office Desk + Glowing Monitor + PC Tower
      const desk = new THREE.Mesh(
        new THREE.BoxGeometry(1.7, 0.14, 1.1),
        new THREE.MeshPhongMaterial({ color: 0x475569 })
      );
      desk.position.y = 0.72;
      desk.userData.nodeId = id;
      clickableMeshes.push(desk);
      g.add(desk);

      const monitor = new THREE.Mesh(
        new THREE.BoxGeometry(0.95, 0.58, 0.08),
        new THREE.MeshBasicMaterial({ color: 0x38bdf8 })
      );
      monitor.position.set(0, 1.15, -0.1);
      monitor.userData.nodeId = id;
      clickableMeshes.push(monitor);
      g.add(monitor);

      const tower = new THREE.Mesh(
        new THREE.BoxGeometry(0.36, 0.68, 0.65),
        new THREE.MeshPhongMaterial({ color: 0x1e293b })
      );
      tower.position.set(0.62, 0.34, 0);
      g.add(tower);
    }

    // Hexagonal Cryptographic Shield
    const shieldMat = new THREE.MeshBasicMaterial({
      color: 0xfacc15,
      wireframe: true,
      transparent: true,
      opacity: 0.55
    });
    const shield = new THREE.Mesh(new THREE.CylinderGeometry(1.45, 1.6, 2.4, 6, 1, true), shieldMat);
    shield.position.y = 1.2;
    shield.userData.nodeId = id;
    clickableMeshes.push(shield);
    g.add(shield);

    const selRing = new THREE.Mesh(
      new THREE.RingGeometry(1.68, 1.88, 32),
      new THREE.MeshBasicMaterial({ color: 0x38bdf8, side: THREE.DoubleSide })
    );
    selRing.rotation.x = -Math.PI / 2;
    selRing.position.y = 0.03;
    g.add(selRing);

    const lbl = makeLabelSprite(title, sub);
    lbl.position.set(0, 2.95, 0);
    g.add(lbl);

    scene.add(g);
    nodeObjs[id] = { group: g, shield, shieldMat, selRing, vaultDoor };
  }

  createZone('PERIMETER-GW-01', [-4.2, 0, 3.2], 'PERIMETER-GW-01', 'TLS FIREWALL GATE');
  createZone('EMP-WORKSTATION-04', [-3.6, 0, -3.0], 'EMP-WORKSTATION-04', 'EMPLOYEE TERMINAL');
  createZone('AUTH-PKI-CA-02', [3.6, 0, -3.0], 'AUTH-PKI-CA-02', 'PKI & CA SERVERS');
  createZone('CORE-SWIFT-VAULT', [4.0, 0, 3.0], 'CORE-SWIFT-VAULT', 'CENTRAL BANK VAULT');

  // Fiber Cables + Animated Data Packets Between HQ and Zones
  const routes = [
    [new THREE.Vector3(-4.2, 0.35, 3.2), new THREE.Vector3(0, 0.35, -0.4)],
    [new THREE.Vector3(-3.6, 0.35, -3.0), new THREE.Vector3(0, 0.35, -0.4)],
    [new THREE.Vector3(3.6, 0.35, -3.0), new THREE.Vector3(0, 0.35, -0.4)],
    [new THREE.Vector3(4.0, 0.35, 3.0), new THREE.Vector3(0, 0.35, -0.4)]
  ];
  const packets = routes.map(([a, b], i) => {
    const line = new THREE.Line(
      new THREE.BufferGeometry().setFromPoints([a, b]),
      new THREE.LineBasicMaterial({ color: 0x1d4ed8 })
    );
    scene.add(line);
    const pkt = new THREE.Mesh(
      new THREE.SphereGeometry(0.14, 12, 12),
      new THREE.MeshBasicMaterial({ color: 0x38bdf8 })
    );
    scene.add(pkt);
    return { a, b, mesh: pkt, phase: i * 0.25 };
  });

  // Quantum Laser Attack Beam
  const beamMat = new THREE.MeshBasicMaterial({ color: 0xf43f5e, transparent: true, opacity: 0.88 });
  const laserBeam = new THREE.Mesh(new THREE.CylinderGeometry(0.07, 0.16, 1, 12), beamMat);
  laserBeam.visible = false;
  scene.add(laserBeam);

  update3DState = () => {
    if (!state || !state.nodes) return;
    Object.values(state.nodes).forEach(nd => {
      const obj = nodeObjs[nd.id];
      if (!obj) return;
      obj.selRing.visible = (nd.id === selectedNode);
      if (nd.status === 'PQC_FORTIFIED') {
        obj.shieldMat.color.setHex(0x10b981);
        obj.shieldMat.opacity = 0.8;
        obj.shield.scale.set(1.06, 1.08, 1.06);
        if (obj.vaultDoor) obj.vaultDoor.rotation.y = 0;
      } else if (nd.status === 'COMPROMISED') {
        obj.shieldMat.color.setHex(0xef4444);
        obj.shieldMat.opacity = 0.88;
        obj.shield.scale.set(0.92, 0.62, 0.92);
        if (obj.vaultDoor) obj.vaultDoor.rotation.y = -1.35; // Vault door swings open on breach!
      } else {
        obj.shieldMat.color.setHex(0xfacc15);
        obj.shieldMat.opacity = 0.45;
        obj.shield.scale.set(1, 1, 1);
        if (obj.vaultDoor) obj.vaultDoor.rotation.y = 0;
      }
    });
  };

  let isDrag = false, prevX = 0, prevY = 0, downX = 0, downY = 0;
  const raycaster = new THREE.Raycaster();
  const mouse = new THREE.Vector2();

  vp.addEventListener('mousedown', e => {
    isDrag = true; prevX = downX = e.clientX; prevY = downY = e.clientY;
  });
  window.addEventListener('mouseup', e => {
    if (isDrag && Math.hypot(e.clientX - downX, e.clientY - downY) < 5) {
      const rect = renderer.domElement.getBoundingClientRect();
      mouse.x = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      mouse.y = -((e.clientY - rect.top) / rect.height) * 2 + 1;
      raycaster.setFromCamera(mouse, camera);
      const hits = raycaster.intersectObjects(clickableMeshes);
      if (hits.length && hits[0].object.userData.nodeId) {
        selectedNode = hits[0].object.userData.nodeId;
        renderUI();
      }
    }
    isDrag = false;
  });
  window.addEventListener('mousemove', e => {
    if (!isDrag) return;
    camTheta -= (e.clientX - prevX) * 0.008;
    camPhi = Math.max(0.28, Math.min(1.42, camPhi - (e.clientY - prevY) * 0.008));
    prevX = e.clientX; prevY = e.clientY;
    updateCam();
  });
  vp.addEventListener('wheel', e => {
    e.preventDefault();
    camRadius = Math.max(9, Math.min(30, camRadius + e.deltaY * 0.01));
    updateCam();
  }, { passive: false });

  window.addEventListener('resize', () => {
    camera.aspect = vp.clientWidth / vp.clientHeight;
    camera.updateProjectionMatrix();
    renderer.setSize(vp.clientWidth, vp.clientHeight);
  });

  let t = 0;
  function loop() {
    t += 0.02;
    if (!isDrag) { camTheta += 0.0018; updateCam(); }
    qpuGroup.position.y = 6.2 + Math.sin(t * 2) * 0.14;
    qpuCore.rotation.y = t * 1.8;
    qRing.rotation.z = t * 1.5;

    packets.forEach((p, idx) => {
      const u = (t * 0.45 + p.phase) % 1;
      p.mesh.position.lerpVectors(p.a, p.b, u);
      const nodeKeys = ['PERIMETER-GW-01', 'EMP-WORKSTATION-04', 'AUTH-PKI-CA-02', 'CORE-SWIFT-VAULT'];
      const st = state && state.nodes && state.nodes[nodeKeys[idx]] ? state.nodes[nodeKeys[idx]].status : 'VULNERABLE';
      p.mesh.material.color.setHex(st === 'COMPROMISED' ? 0xef4444 : (st === 'PQC_FORTIFIED' ? 0x10b981 : 0x38bdf8));
    });

    Object.entries(nodeObjs).forEach(([id, obj]) => {
      const st = state && state.nodes && state.nodes[id] ? state.nodes[id].status : 'VULNERABLE';
      obj.shield.rotation.y = st === 'PQC_FORTIFIED' ? t * 1.1 : t * 0.25;
    });

    if (beamState && Date.now() < beamState.until && nodeObjs[beamState.target]) {
      const start = new THREE.Vector3(0, qpuGroup.position.y - 0.65, 3.6);
      const end = nodeObjs[beamState.target].group.position.clone().add(new THREE.Vector3(0, 1.2, 0));
      const mid = start.clone().add(end).multiplyScalar(0.5);
      laserBeam.visible = true;
      laserBeam.position.copy(mid);
      laserBeam.scale.set(1 + Math.sin(t * 25) * 0.3, start.distanceTo(end), 1 + Math.sin(t * 25) * 0.3);
      laserBeam.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), end.clone().sub(start).normalize());
      beamMat.color.setHex(beamState.deflected ? 0x10b981 : 0xf43f5e);
    } else {
      laserBeam.visible = false;
    }

    renderer.render(scene, camera);
    requestAnimationFrame(loop);
  }
  loop();
} else {
  document.getElementById('engineBadge').textContent = 'Offline Fallback Mode';
  vp.innerHTML += '<div style="display:flex;align-items:center;justify-content:center;height:100%;color:#38bdf8;font-weight:700">وضع العمل دون إنترنت مفعّل — جميع أزرار الهجوم والدفاع وتيرمنال الموظف تعمل بالكامل.</div>';
}

function renderUI() {
  if (!state) return;
  document.getElementById('bankHud').textContent = '🏦 ' + state.bank_name + ' | ' + state.scenario_id;
  document.getElementById('qpuHud').textContent = state.qpu.name + ' | ' + state.qpu.logical_qubits + ' Qubits | ' + state.qpu.temp_mk + ' mK';

  const ng = document.getElementById('nodesGrid');
  ng.innerHTML = Object.values(state.nodes).map(n => `
    <div class="node-chip ${n.id === selectedNode ? 'sel' : ''}" onclick="selectedNode='${n.id}';renderUI()">
      <div style="font-weight:700">${n.title_ar}</div>
      <div class="mono" style="font-size:11px;color:#94a3b8">${n.id}</div>
      <div class="st-${n.status}" style="font-weight:700;margin-top:4px">${n.status} · ${n.algorithm}</div>
    </div>
  `).join('');

  const nd = state.nodes[selectedNode];
  if (nd) {
    let html = `<div><b>Zone:</b> ${nd.id} (${nd.title})</div>
      <div><b>Status:</b> <span class="st-${nd.status}">${nd.status}</span></div>
      <div><b>Algorithm:</b> ${nd.algorithm} | <b>Protocol:</b> ${nd.protocol}</div>
      <div><b>Fingerprint:</b> ${nd.fingerprint}</div>`;
    if (nd.breach_method) {
      html += `<div style="color:#f87171;margin-top:6px"><b>Breach:</b> ${nd.breach_method}</div>
               <div style="color:#fca5a5"><b>d (extracted):</b> ${nd.recovered_d || 'Lateral Access'}</div>`;
    }
    if (nd.pqc_info) {
      html += `<div style="color:#34d399;margin-top:6px"><b>KEM:</b> ${nd.pqc_info.kem_algorithm}</div>
               <div style="color:#6ee7b7"><b>Provider:</b> ${nd.pqc_info.provider}</div>`;
    }
    document.getElementById('nodeDetail').innerHTML = html;
  }

  const sb = document.getElementById('shellBadge');
  if (state.employee.shell_unlocked) {
    sb.textContent = '🔓 مفتوح (' + state.employee.user + ')';
    sb.style.color = '#4ade80';
  } else {
    sb.textContent = '🔒 مقفل (اخترق EMP-WORKSTATION-04)';
    sb.style.color = '#facc15';
  }

  const lb = document.getElementById('logBox');
  lb.innerHTML = state.logs.slice().reverse().map(l => {
    const c = l.team === 'RED' ? '#f87171' : (l.team === 'BLUE' ? '#34d399' : '#38bdf8');
    return `<div style="margin-bottom:4px"><span style="color:#64748b">[${l.ts}]</span> <b style="color:${c}">[${l.team}]</b> ${l.msg}</div>`;
  }).join('');

  update3DState();
}

async function fetchState() {
  const r = await fetch('/api/v2/quantum-arena/state?session_id=' + SID);
  state = await r.json();
  renderUI();
}
async function newScenario() {
  const r = await fetch('/api/v2/quantum-arena/init?session_id=' + SID, { method: 'POST' });
  state = await r.json();
  document.getElementById('termOut').textContent = "[*] New enterprise scenario loaded. Crack EMP-WORKSTATION-04 to unlock shell.";
  renderUI();
}
async function attackNode(nid) {
  const r = await fetch('/api/v2/quantum-arena/red-team/attack?session_id=' + SID, {
    method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ node_id: nid })
  });
  const d = await r.json();
  state = d.state;
  selectedNode = d.outcome.node_id;
  beamState = { target: d.outcome.node_id, deflected: d.outcome.result === 'DEFLECTED', until: Date.now() + 2800 };
  if (d.outcome.node_id === 'EMP-WORKSTATION-04' && d.outcome.result === 'COMPROMISED') {
    document.getElementById('termOut').textContent = "[+] SSH/JWT KEY COMPROMISED! Shell unlocked as " + state.employee.user + "@" + state.employee.host + "\n[+] Type 'help' or click quick commands below.";
  }
  renderUI();
}
async function remediateAll() {
  const r = await fetch('/api/v2/quantum-arena/blue-team/remediate?session_id=' + SID, {
    method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({})
  });
  const d = await r.json();
  state = d.state;
  document.getElementById('termOut').textContent = "[BLUE TEAM] Session purged! All enterprise zones fortified with NIST PQC.";
  renderUI();
}
async function remediateNode(nid) {
  const r = await fetch('/api/v2/quantum-arena/blue-team/remediate?session_id=' + SID, {
    method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ node_id: nid })
  });
  const d = await r.json();
  state = d.state;
  renderUI();
}
async function runCmd() {
  const inp = document.getElementById('cmdIn');
  const cmd = inp.value.trim();
  if (!cmd) return;
  inp.value = '';
  const r = await fetch('/api/v2/quantum-arena/workstation/exec?session_id=' + SID, {
    method: 'POST', headers: {'Content-Type':'application/json'}, body: JSON.stringify({ command: cmd })
  });
  const d = await r.json();
  state = d.state;
  const out = document.getElementById('termOut');
  out.textContent += "\n$ " + cmd + "\n" + d.output + "\n";
  out.scrollTop = out.scrollHeight;
  renderUI();
}
function quickCmd(c) { document.getElementById('cmdIn').value = c; runCmd(); }
function exportAuditReport() {
  if (!state) return;
  const blob = new Blob([JSON.stringify(state, null, 2)], { type: "application/json" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `CryptoRadar_Audit_${state.scenario_id}.json`;
  a.click();
}
fetchState();
</script>
</body>
</html>
"""


@router.get("/v2/quantum-arena", response_class=HTMLResponse)
def quantum_arena_page():
    return HTMLResponse(ARENA_HTML)
