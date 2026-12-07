"""Pytest verification suite for KeySentinel backend, cryptography, and quantified objectives."""
import sys
from pathlib import Path

from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app import app
from backend.security import CRYPTO_BACKEND, PASSWORD_ALGORITHM, digest, password_hash, password_verify, seal, unseal
from backend.security_tools import evaluate_academic_objectives, verify_cryptographic_primitives
from backend.store import verify_database_integrity


client = TestClient(app)


def test_frontend_and_health_endpoints():
    r_root = client.get("/")
    assert r_root.status_code == 200

    r_ui = client.get("/static/index.html")
    assert r_ui.status_code == 200
    assert len(r_ui.text) > 1000

    r_health = client.get("/api/health")
    assert r_health.status_code == 200
    body = r_health.json()
    assert body["status"] == "healthy"
    assert body["database_query"] is True


def test_database_and_cryptographic_primitives():
    db_status = verify_database_integrity()
    assert db_status["integrity_status"] == "ok"
    assert db_status["tables_verified"] == 15

    crypto_status = verify_cryptographic_primitives()
    assert crypto_status["status"] == "healthy"
    assert crypto_status["aes_256_gcm_authenticated"] is True
    assert crypto_status["tamper_detection_verified"] is True
    assert crypto_status["hmac_sha256_deterministic"] is True
    assert crypto_status["hkdf_domain_separation"] is True

    # Argon2id / scrypt password hashing check
    hashed = password_hash("KeySentinel-Test-2026!")
    assert password_verify(hashed, "KeySentinel-Test-2026!") is True
    assert password_verify(hashed, "wrong-password") is False
    assert PASSWORD_ALGORITHM in ("argon2id", "scrypt (development fallback)")
    assert "AES-256-GCM" in CRYPTO_BACKEND

    # AES-256-GCM tamper rejection raises ValueError
    ct = seal("sensitive-totp-seed")
    assert unseal(ct) == "sensitive-totp-seed"
    try:
        unseal(ct[:-4] + "AAAA")
        raise AssertionError("Tampered ciphertext should fail authentication")
    except ValueError:
        pass

    assert digest("ks_live_example", "fingerprint") != digest("ks_live_example", "audit")


def test_quantified_objectives_live_evaluation():
    report = evaluate_academic_objectives()
    assert report["all_objectives_verified"] is True
    objectives = {obj["id"]: obj for obj in report["objectives"]}

    # Objective 1: >= 100 keys, 0 plaintext secrets
    o1 = objectives[1]
    assert o1["status"] == "VERIFIED"
    assert o1["metrics"]["total_keys_managed"] >= 100
    assert o1["metrics"]["plaintext_secrets_in_db"] == 0
    assert o1["metrics"]["hmac_sha256_fingerprint_integrity"] == "100%"

    # Objective 2: >= 5 indicators, >= 90% detection rate
    o2 = objectives[2]
    assert o2["status"] == "VERIFIED"
    assert o2["metrics"]["indicators_evaluated_count"] >= 5
    rate = float(o2["metrics"]["detection_rate_achieved"].rstrip("%"))
    assert rate >= 90.0

    # Objective 3: >= 4 attack scenarios, < 2000 ms latency
    o3 = objectives[3]
    assert o3["status"] == "VERIFIED"
    assert o3["metrics"]["attack_scenarios_count"] >= 4
    assert o3["metrics"]["attack_scenarios_contained"] == o3["metrics"]["attack_scenarios_count"]
    assert o3["metrics"]["max_measured_latency_ms"] < 2000.0
    assert o3["metrics"]["latency_sla_satisfied"] is True


def test_api_objectives_endpoint():
    resp = client.get("/api/objectives")
    assert resp.status_code == 200
    data = resp.json()
    assert data["all_objectives_verified"] is True
    assert len(data["objectives"]) == 3


def test_external_auth_rejects_unverified_jwt():
    import base64
    import json

    header = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').rstrip(b"=").decode()
    payload = base64.urlsafe_b64encode(
        json.dumps({"email": "attacker@example.com", "name": "Attacker"}).encode()
    ).rstrip(b"=").decode()
    forged_jwt = f"{header}.{payload}."

    resp = client.post(
        "/api/auth/external",
        json={"provider": "google", "token": forged_jwt, "email": "attacker@example.com", "name": "Attacker"},
    )
    assert resp.status_code == 401
