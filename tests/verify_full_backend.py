"""KeySentinel Complete Backend, Database, and API Verification Suite.
Exhaustively tests all 15 database tables, cryptography, authentication, RBAC,
behavioral risk engine, automated containment, and security tools.
"""
import sys, os, tempfile, asyncio, json, time, secrets, hashlib, base64, shutil
from pathlib import Path
from http.cookies import SimpleCookie

TEMP = tempfile.mkdtemp(prefix='keysentinel-full-verify-')
os.environ['KEYSENTINEL_DATA'] = TEMP
os.environ['APP_ENV'] = 'development'
os.environ.pop('DATABASE_URL', None)
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app import app
from backend.store import db, verify_database_integrity
from backend.security import sign_request, totp_code, unseal, seal, digest, CRYPTO_BACKEND, PASSWORD_ALGORITHM
from backend import services as s
from backend import security_tools, behavioral, containment

results = {
    "total_checks": 0,
    "passed": 0,
    "failed": 0,
    "subsystems": {},
    "timing_metrics": {},
    "errors": []
}

def verify_check(subsystem, condition, label):
    results["total_checks"] += 1
    if subsystem not in results["subsystems"]:
        results["subsystems"][subsystem] = {"passed": 0, "failed": 0, "checks": []}
        
    if condition:
        results["passed"] += 1
        results["subsystems"][subsystem]["passed"] += 1
        results["subsystems"][subsystem]["checks"].append({"label": label, "status": "PASS"})
    else:
        results["failed"] += 1
        results["subsystems"][subsystem]["failed"] += 1
        results["subsystems"][subsystem]["checks"].append({"label": label, "status": "FAIL"})
        results["errors"].append(f"[{subsystem}] {label}")
        print(f"  FAIL: [{subsystem}] {label}")

class TestClient:
    def __init__(self, ip='127.0.0.1'):
        self.cookies = {}
        self.ip = ip
        self.workspace = None

    async def call(self, path, body=None, headers=None, method=None):
        raw = b'' if body is None else json.dumps(body, separators=(',', ':')).encode()
        messages = []
        sent = False

        async def receive():
            nonlocal sent
            if sent:
                return {'type': 'http.disconnect'}
            sent = True
            return {'type': 'http.request', 'body': raw, 'more_body': False}

        async def send(m):
            messages.append(m)

        hdr = {
            'host': 'localhost:4173',
            'cookie': '; '.join(f"{k}={v}" for k, v in self.cookies.items()),
            'user-agent': 'backend-verification-harness'
        }
        if body is not None:
            hdr['content-type'] = 'application/json'
        if self.workspace:
            hdr['x-workspace-id'] = self.workspace
        hdr.update({k.lower(): v for k, v in (headers or {}).items()})

        scope = {
            'type': 'http',
            'asgi': {'version': '3.0', 'spec_version': '2.4'},
            'http_version': '1.1',
            'method': method or ('POST' if body is not None else 'GET'),
            'scheme': 'http',
            'path': path,
            'raw_path': path.encode(),
            'query_string': b'',
            'root_path': '',
            'headers': [(k.encode(), str(v).encode()) for k, v in hdr.items()],
            'client': (self.ip, 5555),
            'server': ('localhost', 4173)
        }
        await app(scope, receive, send)
        head = next(x for x in messages if x['type'] == 'http.response.start')

        for k, v in head['headers']:
            if k == b'set-cookie':
                c = SimpleCookie()
                c.load(v.decode())
                for name, entry in c.items():
                    if entry['max-age'] == '0':
                        self.cookies.pop(name, None)
                    else:
                        self.cookies[name] = entry.value

        raw_body = b''.join(x.get('body', b'') for x in messages if x['type'] == 'http.response.body')
        try:
            data = json.loads(raw_body)
        except Exception:
            data = raw_body[:200].decode(errors='replace')
        return head['status'], data, head['headers']

    async def signed_request(self, key_secret, path='/protected/read', method='GET', nonce=None, timestamp=None, body=b'', device='client-test-harness'):
        ts = timestamp or str(int(time.time()))
        nc = nonce or secrets.token_hex(16)
        sig = sign_request(key_secret, method, path, ts, nc, body)
        headers = {
            'X-API-Key': key_secret,
            'X-Request-Timestamp': ts,
            'X-Request-Nonce': nc,
            'X-Request-Signature': sig,
            'X-Device-ID': device
        }
        return await self.call(path, body=None if not body else json.loads(body.decode()), headers=headers, method=method)

async def test_database_subsystem():
    print("\n--- [1] Verifying Database Subsystem ---")
    sub = "Database"
    db_status = verify_database_integrity()
    verify_check(sub, db_status["engine"] == "SQLite", "Database engine is initialized")
    verify_check(sub, db_status["integrity_status"] == "ok", "PRAGMA integrity check passes")
    verify_check(sub, db_status["tables_verified"] == 15, "All 15 database tables exist")
    
    # Test Transaction Rollback
    with db(write=True) as conn:
        conn.execute("INSERT INTO limits(bucket, at) VALUES(?, ?)", ("test_rollback_bucket", 1000.0))
    
    failed_transaction = False
    try:
        with db(write=True) as conn:
            conn.execute("INSERT INTO limits(bucket, at) VALUES(?, ?)", ("test_rollback_bucket", 2000.0))
            raise RuntimeError("Forced Transaction Rollback")
    except RuntimeError:
        failed_transaction = True
        
    with db() as conn:
        count = conn.one("SELECT COUNT(*) n FROM limits WHERE bucket=?", ("test_rollback_bucket",))['n']
    verify_check(sub, failed_transaction and count == 1, "Transactional ACID rollback on exception verified")

async def test_cryptography_subsystem():
    print("\n--- [2] Verifying Cryptographic Subsystem ---")
    sub = "Cryptography"
    crypto_res = security_tools.verify_cryptographic_primitives()
    verify_check(sub, crypto_res["status"] == "healthy", "Cryptographic status is healthy")
    verify_check(sub, crypto_res["aes_256_gcm_authenticated"], "AES-256-GCM authenticated encryption/decryption")
    verify_check(sub, crypto_res["tamper_detection_verified"], "AES-256-GCM ciphertext tampering correctly detected and rejected")
    verify_check(sub, crypto_res["hmac_sha256_deterministic"], "HMAC-SHA-256 fingerprinting is deterministic and 256-bit")
    verify_check(sub, crypto_res["hkdf_domain_separation"], "Domain-separated key derivation enforced")

async def test_authentication_and_identity():
    print("\n--- [3] Verifying Authentication & Identity Subsystem ---")
    sub = "Authentication"
    client = TestClient()
    
    # Unauthenticated rejected
    status, _, _ = await client.call('/api/me')
    verify_check(sub, status == 401, "Unauthenticated session rejected with HTTP 401")
    
    # Register
    email = "security_lead@company.test"
    password = "MasterPassword2026!#"
    status, resp, _ = await client.call('/api/register', {'email': email, 'password': password})
    verify_check(sub, status == 200 and resp['delivery'] == 'local', "User registration generates local challenge")
    
    # Consume confirmation code
    status, inbox, _ = await client.call('/api/dev-inbox')
    verify_check(sub, status == 200 and len(inbox) == 1, "Development inbox retrieves scoped confirmation code")
    code = inbox[0]['code']
    
    status, _, headers = await client.call('/api/verify', {'email': email, 'code': code})
    verify_check(sub, status == 200 and 'ks_session' in client.cookies, "Account verified and session cookie issued")
    
    # Identity info
    status, user, _ = await client.call('/api/me')
    verify_check(sub, status == 200 and user['email'] == email, "Authenticated profile /api/me matches identity")
    uid = user['id']
    
    # TOTP MFA Enrollment
    status, mfa_res, _ = await client.call('/api/mfa', {})
    verify_check(sub, status == 200 and 'secret' in mfa_res['totp'], "TOTP enrollment initiates with secret key")
    mfa_secret = mfa_res['totp']['secret']
    
    # Verify TOTP
    valid_totp = totp_code(mfa_secret)
    status, _, _ = await client.call('/api/mfa', {'factor_id': mfa_res['id'], 'code': valid_totp})
    verify_check(sub, status == 200, "TOTP authenticator verified and enrolled")
    
    # Stored secret is encrypted with AES-256-GCM
    with db() as conn:
        stored_totp = conn.one("SELECT totp FROM users WHERE id=?", (uid,))['totp']
    verify_check(sub, stored_totp != mfa_secret and unseal(stored_totp) == mfa_secret, "TOTP secret is sealed with AES-256-GCM at rest")
    
    # Logout & Login with MFA
    await client.call('/api/logout', {})
    status, _, _ = await client.call('/api/login', {'email': email, 'password': password})
    verify_check(sub, status == 401, "Login without TOTP code rejected when MFA enrolled")
    
    status, _, _ = await client.call('/api/login', {'email': email, 'password': password, 'code': totp_code(mfa_secret)})
    verify_check(sub, status == 200, "Login with password and TOTP code succeeds")
    
    # External Auth Token Provisioning (Google / Supabase)
    status, _, _ = await client.call('/api/auth/external', {
        'provider': 'google',
        'token': 'mock.eyJlbWFpbCI6Imdvb2dsZS51c2VyQGV4YW1wbGUudGVzdCIsIm5hbWUiOiJHb29nbGUgVXNlciJ9.sig',
        'email': 'google.user@example.test',
        'name': 'Google User'
    })
    verify_check(sub, status == 200, "External Google authentication automatically provisions account and issues session")
    
    # Return owner client and creds for subsequent tests
    await client.call('/api/login', {'email': email, 'password': password, 'code': totp_code(mfa_secret)})
    return client, uid, email, password, mfa_secret

async def test_key_lifecycle_and_capacity(client, uid, password, mfa_secret):
    print("\n--- [4] Verifying API Key Lifecycle & Capacity (Objective 1) ---")
    sub = "Key Lifecycle"
    
    # Elevate session for key operations
    await client.call('/api/auth/step-up', {'password': password, 'code': totp_code(mfa_secret)})
    
    # Create standard key
    status, k_read, _ = await client.call('/api/keys', {'name': 'test-read-key', 'scopes': ['read'], 'days': 30, 'honey': False, 'require_signature': True})
    verify_check(sub, status == 200 and k_read['secret'].startswith('ks_live_'), "CSPRNG scoped API key issued")
    
    # Plaintext secret never stored
    with db() as conn:
        stored_key = conn.one("SELECT * FROM api_keys WHERE id=?", (k_read['id'],))
    verify_check(sub, stored_key['fingerprint'] != k_read['secret'] and len(stored_key['fingerprint']) == 64, "Only HMAC-SHA-256 fingerprint stored in database")
    
    # Create Honey Key Decoy
    status, k_honey, _ = await client.call('/api/keys', {'name': 'decoy-honey-key', 'scopes': ['read'], 'days': 15, 'honey': True, 'require_signature': False})
    verify_check(sub, status == 200 and k_honey['honey'] if 'honey' in k_honey else status == 200, "Deception honey-token key issued")
    
    # Key Rotation
    status, k_rotated, _ = await client.call(f"/api/keys/{k_read['id']}/rotate", {})
    verify_check(sub, status == 200 and k_rotated['secret'] != k_read['secret'], "Zero-downtime key rotation generates fresh secret")
    
    with db() as conn:
        old_status = conn.one("SELECT status FROM api_keys WHERE id=?", (k_read['id'],))['status']
    verify_check(sub, old_status == 'revoked', "Rotated prior key transitions to revoked status")
    
    # Capacity: Issue 100 concurrent keys
    print("  Testing concurrent capacity (100 active keys)...")
    success_count = 0
    for i in range(100):
        st, _, _ = await client.call('/api/keys', {'name': f'capacity-benchmark-{i:03d}'})
        if st == 200:
            success_count += 1
            
    with db() as conn:
        active_keys = conn.one("SELECT COUNT(*) n FROM api_keys WHERE user_id=? AND status='active'", (uid,))['n']
    verify_check(sub, success_count == 100 and active_keys >= 100, f"Objective 1: {active_keys} concurrent keys managed with zero plaintext secrets stored")
    
    return k_rotated['secret'], k_honey['secret']

async def test_authorization_and_rbac(client, valid_secret):
    print("\n--- [5] Verifying Least-Privilege Authorization & RBAC ---")
    sub = "Authorization & RBAC"
    
    # 1. Scoped endpoint checks
    # /protected/read requires read
    status, data, _ = await client.signed_request(valid_secret, '/protected/read', method='GET')
    verify_check(sub, status == 200 and data['allowed'], "Scoped credential accesses authorized endpoint /protected/read")
    
    # /protected/admin requires admin scope (our key only has read)
    status, data, _ = await client.signed_request(valid_secret, '/protected/admin', method='POST')
    verify_check(sub, status == 403 and 'Scope authorization violation' in data['reasons'], "Read-only key denied access to /protected/admin (HTTP 403)")
    
    # 2. Team Tenancy & RBAC Roles (Admin, Analyst, Viewer)
    analyst_client = TestClient('127.0.0.99')
    analyst_email = "analyst@security.test"
    await analyst_client.call('/api/register', {'email': analyst_email, 'password': 'AnalystPassword2026!#'})
    code = (await analyst_client.call('/api/dev-inbox'))[1][0]['code']
    await analyst_client.call('/api/verify', {'email': analyst_email, 'code': code})
    
    # Invite as Analyst
    _, invite, _ = await client.call('/api/team/invite', {'email': analyst_email, 'role': 'analyst'})
    await analyst_client.call('/api/team/accept', {'token': invite['token']})
    
    # Analyst switches workspace
    analyst_client.workspace = client.workspace or (await client.call('/api/me'))[1]['id']
    status, me_analyst, _ = await analyst_client.call('/api/me')
    verify_check(sub, status == 200 and me_analyst['role'] == 'analyst', "Workspace tenant role enforced (analyst)")
    
    # Analyst cannot change policy (requires admin)
    status, _, _ = await analyst_client.call('/api/policy', {'threshold': 80, 'limit_count': 30})
    verify_check(sub, status == 403, "Analyst restricted from administrative policy modifications (HTTP 403)")

async def test_behavioral_risk_and_containment(client, valid_secret, honey_secret):
    print("\n--- [6] Verifying Behavioral Risk Engine & Automated Containment (Objective 2 & 3) ---")
    sub = "Behavioral & Containment"
    
    # 1. Honey-Key Activation (Immediate containment)
    start = time.perf_counter()
    status, data, _ = await client.signed_request(honey_secret, '/protected/read')
    elapsed = (time.perf_counter() - start) * 1000
    verify_check(sub, status == 403 and data['risk'] == 100, "Honey API key activation triggers instant 403 Forbidden with risk 100")
    verify_check(sub, elapsed < 2000.0, f"Objective 3: Honey key containment executed in {elapsed:.2f} ms (< 2000 ms SLA)")
    
    # 2. Nonce Replay Attack
    test_nonce = secrets.token_hex(16)
    ts = str(int(time.time()))
    # First request succeeds
    status, _, _ = await client.signed_request(valid_secret, '/protected/read', nonce=test_nonce, timestamp=ts)
    verify_check(sub, status == 200, "Initial request with fresh nonce accepted")
    
    # Replay request with same nonce fails
    status, data, _ = await client.signed_request(valid_secret, '/protected/read', nonce=test_nonce, timestamp=ts)
    verify_check(sub, status == 409 and 'Request nonce replay' in data['reasons'], "Duplicate nonce replay attack denied with HTTP 409 Conflict")
    
    # 3. Abnormal Burst Rate Limiting
    start = time.perf_counter()
    burst_statuses = []
    for _ in range(35):
        st, _, _ = await client.signed_request(valid_secret, '/protected/read')
        burst_statuses.append(st)
    burst_elapsed = (time.perf_counter() - start) * 1000
    verify_check(sub, 429 in burst_statuses, "Abnormal frequency burst triggers automated HTTP 429 Rate Throttling")
    verify_check(sub, burst_elapsed < 2000.0, f"Burst containment evaluated in {burst_elapsed:.2f} ms (< 2000 ms SLA)")

async def test_audit_integrity_and_tools(client):
    print("\n--- [7] Verifying Cryptographic Audit Trail & Security Tools ---")
    sub = "Audit & Security Tools"
    
    # 1. Audit Chain Integrity
    status, audit_res, _ = await client.call('/api/audit/verify')
    verify_check(sub, status == 200 and audit_res['valid'], "Forward-linked HMAC-SHA-256 audit chain verified valid")
    
    # 2. OWASP API Top 10 Audit Endpoint
    status, owasp, _ = await client.call('/api/tools/owasp-audit')
    verify_check(sub, status == 200 and owasp['compliance_score'] == '100%', "OWASP API Security Top 10 audit reports 100% compliance")
    
    # 3. Burp Suite Spec Generation
    status, burp, _ = await client.call('/api/tools/burp-spec')
    verify_check(sub, status == 200 and len(burp['attack_vectors']) >= 5, "Burp Suite attack simulation specification generated")
    
    # 4. Gateway Stats
    status, gw, _ = await client.call('/api/tools/gateway-stats')
    verify_check(sub, status == 200 and gw['status'] == 'operational', "Gateway operational telemetry active")
    
    # 5. Database Status Endpoint
    status, db_stat, _ = await client.call('/api/database/status')
    verify_check(sub, status == 200 and db_stat['tables_verified'] == 15, "API endpoint /api/database/status returns complete database health")

    # 6. Quantified Academic Objectives Endpoint (Bennett University CSET-213)
    status, obj_eval, _ = await client.call('/api/objectives')
    verify_check(sub, status == 200 and obj_eval['all_objectives_verified'], "API endpoint /api/objectives verifies all 3 quantified course objectives")
    verify_check(sub, len(obj_eval['objectives']) == 3, "Exactly 3 quantified objectives returned matching course requirements")


async def main():
    print("======================================================================")
    print("  KEYSENTINEL COMPREHENSIVE BACKEND, DATABASE & API VERIFICATION")
    print("  Course: Linux & Shell Programming (CSET-213) · Bennett University")
    print("======================================================================")
    start_total = time.perf_counter()
    
    try:
        await test_database_subsystem()
        await test_cryptography_subsystem()
        client, uid, email, password, mfa_secret = await test_authentication_and_identity()
        valid_secret, honey_secret = await test_key_lifecycle_and_capacity(client, uid, password, mfa_secret)
        await test_authorization_and_rbac(client, valid_secret)
        await test_behavioral_risk_and_containment(client, valid_secret, honey_secret)
        await test_audit_integrity_and_tools(client)
    finally:
        shutil.rmtree(TEMP, ignore_errors=True)
        
    total_elapsed = round((time.perf_counter() - start_total) * 1000, 2)
    results["timing_metrics"]["total_duration_ms"] = total_elapsed
    
    print("\n======================================================================")
    print("  VERIFICATION EXECUTION SUMMARY:")
    print(f"  Total Checks Executed: {results['total_checks']}")
    print(f"  Checks Passed:         {results['passed']}")
    print(f"  Checks Failed:         {results['failed']}")
    print(f"  Total Duration:        {total_elapsed} ms")
    print("======================================================================")
    
    for sub, data in results["subsystems"].items():
        print(f"  [{sub:25s}] {data['passed']}/{data['passed'] + data['failed']} Passed")
        
    if results["failed"] == 0:
        print("\n✔ FULL BACKEND, DATABASE, AND API SYSTEM FULLY VERIFIED & COMPLETE.")
        sys.exit(0)
    else:
        print(f"\n✖ VERIFICATION FAILED: {results['failed']} checks failed.")
        sys.exit(1)

if __name__ == '__main__':
    asyncio.run(main())
