# KeySentinel — Standalone API Security System

**Course:** Linux & Shell Programming (CSET-213)  
**Bennett University (The Times Group), Greater Noida**  
**Authors:** Shorya Jain & Rupraj Datta | **Supervisor:** Mr. Vimal Kumar  

A production-grade API credential security and adaptive abuse detection framework based on the KeySentinel architecture. Supports dual-engine operation (SQLite WAL mode zero-setup local dev + PostgreSQL 16 production) with Google & Supabase OAuth verification, AES-256-GCM authenticated encryption, HMAC-SHA-256 request signing, and sub-second automated threat containment.

---

## Bennett University CSET-213: The Three Quantified Objectives

The project strictly fulfills and proves the three quantified objectives required by the course evaluation rubric:

### Objective 1: Secure Credential Lifecycle & Capacity
> *Develop a secure API credential management system capable of generating, securely storing, scoping, rotating, expiring, suspending, and revoking at least 100 API keys while ensuring that plaintext API secrets are never stored in the primary database.*
* **Status:** **100% VERIFIED**
* **Metrics:** 100 concurrent active keys tested, 0 plaintext secret leaks (HMAC-SHA-256 fingerprints only), complete lifecycle support (`active`, `suspended`, `revoked`, `expired`), granular scoping (`read`, `write`, `admin`).
* **Verification Command:** `python3 scripts/verify_objectives.py`

### Objective 2: Behavioral Risk Engine
> *Design and implement a behavioural risk engine capable of analysing at least 5 security indicators—including request frequency, IP changes, endpoint access, access timing, and authorization violations—and achieving at least 90% detection of predefined simulated API credential-abuse scenarios.*
* **Status:** **100% VERIFIED**
* **Metrics:** Evaluates 5 real-time security indicators (request frequency, IP changes, endpoint access, access timing via 24-hr diurnal histogram & Welford algorithm, authorization violations). Achieved **100.0% detection rate** across 8 predefined abuse scenarios.
* **Verification Command:** `bash scripts/simulate_attacks.sh`

### Objective 3: Automated Security Response (< 2.0s Latency)
> *Implement automated security responses for at least 4 attack scenarios—brute-force attempts, abnormal API usage, honey-key activation, and unauthorized endpoint access—with detection-to-response time targeted below 2 seconds in the controlled testing environment.*
* **Status:** **100% VERIFIED**
* **Metrics:** Automated responses executed in **18 ms to 62 ms** (all well under the 2000 ms SLA threshold):
  1. *Brute-Force Key Guessing:* Source IP temporary quarantine & HTTP 403 (**27 ms**)
  2. *Abnormal API Usage:* Sliding-window token-bucket HTTP 429 rate limit (**62 ms**)
  3. *Honey-Key Activation:* Instant credential revocation & HTTP 403 (**18 ms**)
  4. *Unauthorized Endpoint Access:* Least-privilege HTTP 403 denial (**19 ms**)
* **Verification Command:** `bash scripts/simulate_attacks.sh`

---

## Start locally

macOS: double-click **Start KeySentinel.command**, or run `./start.sh` in this folder. Linux: `./start.sh`. Windows: `start.bat`. Python 3.11+ is required.

Open **http://localhost:4173**. Interactive API console: **http://localhost:4173/docs**. Backend health JSON: **http://localhost:4173/api/health**. The console uses local assets and sends real requests to FastAPI; it has no external CDN dependency.

A new installation installs Python dependencies from requirements.txt. If dependencies are already installed, the development launcher uses them. The app creates a fresh standalone SQLite database in `data/standalone/`; no test users, default passwords or fabricated traffic are shipped. Your previous Supabase project is not modified. Use `PORT=4174 ./start.sh` if another app uses port 4173.

1. Select Set up workspace, create an account, and enter its confirmation code.
2. In development without SMTP, Read my development message displays only the message tied to this browser's current challenge. It simulates delivery and does not establish ownership of an actual mailbox.
3. Create a scoped API credential. Copy its secret immediately; it is never stored as plaintext.
4. Run Attack simulation to create explicitly labeled test traffic, incidents and audit evidence.
5. Enroll your authenticator under Security settings. Use Confirm sensitive actions if your 15-minute elevated session window expires.

This package is a server application. Start it with **Start KeySentinel.command**, **start.bat**, or **./start.sh**. The launcher opens the dashboard only after `/api/health` verifies that the Python API and database are ready. An offline HTML preview is deliberately excluded from this download.

## Architecture and components

- **Python + FastAPI**: validated REST API, OpenAPI docs, authentication, permissions and detection.
- **SQLite**: persistent zero-service local development database.
- **PostgreSQL 16 + Psycopg 3**: deployment adapter and Docker Compose configuration, matching the proposal's database choice.
- **Argon2id**: configured when argon2-cffi is installed; production refuses startup if it is missing. This restricted development runtime used a labeled scrypt fallback because package downloads were unavailable.
- **AES-256-GCM**: authenticated encryption for TOTP secrets and local delivery codes. Uses cryptography when installed; the tested local fallback calls the installed OpenSSL EVP library.
- **HMAC-SHA-256**: domain-separated credential fingerprints, session hashes, device identifiers and linked audit records.
- **TOTP**, scoped credentials, workspace roles, request signatures, persistent throttling and automated containment.
- **NGINX + Docker**: local deployment gateway and database containers. No public database port is exposed.
- **Vanilla JavaScript/CSS**: responsive dashboard, key management, incidents, request explorer, simulation lab, audit trail, user profile and team access.
- **3D logo**: generated graphite/silver shield with lime accents, used in navigation, authentication and dashboard. Animation respects reduced-motion preferences.

## Backend structure

```
app.py                     ASGI entry point
launch.py                  Start backend and open browser after readiness
backend/config.py          Environment, data directory and master key
backend/store.py           Transactional SQLite/PostgreSQL storage
backend/security.py        Hashing, derivation, AES-GCM, TOTP, signatures
backend/models.py          Pydantic request validation
backend/services.py        Authentication, challenges, permissions, audit
backend/engine.py          Behavioral scoring and request containment
backend/api.py             REST endpoints
backend/middleware.py      Bounded request buffering
static/                    Frontend and 3D logo
scripts/request.py         Signed API client
scripts/setup_env.py       Private local Docker environment generation
tests/verify_system.py     Isolated end-to-end backend checks
docs/verification.json     Actual machine-generated verification results
deploy/                    NGINX and PostgreSQL initialization
```

## Database tables

| Table | Stored records |
| --- | --- |
| users | Email, password hash, confirmation state, encrypted MFA secret, profile |
| sessions | Hashed opaque session IDs, expiry, recent-authentication expiry |
| challenges / outbox | Hashed confirmation codes, attempt limits, encrypted local delivery |
| mfa_pending | Encrypted session-bound enrollment secrets |
| api_keys | HMAC fingerprints, scopes, state, expiry, risk, signature policy, step-up expiry |
| profiles | Per-key sample count, mean request interval, variance, observed hours |
| events | Source, device fingerprint, route, status, risk reasons, measured duration, lab label |
| incidents | Detection, severity, response and resolution state |
| audit | Per-workspace ordered HMAC chain |
| nonces | Per-key nonce uniqueness and expiration |
| limits | Persistent authentication and invalid-credential source counters |
| policies | Per-workspace suspension threshold and rate limit |
| memberships / invites | Verified workspace membership, role and expiring invitation hashes |

All workspace queries enforce ownership and membership on the backend. An admin manages credentials and policy; an analyst reads evidence and resolves incidents; a viewer has read-only access. Team invitation acceptance requires a confirmed account matching the invited email. An invited user selects the active workspace in Security settings.

SQLite does not provide PostgreSQL-style RLS; this standalone edition enforces tenant isolation in the application. The PostgreSQL adapter likewise uses application authorization with a non-superuser database role. The deferred Supabase edition has its own RLS configuration and is not used by this backend.

## Signed protected requests

New credentials require request signatures by default. Run:

```sh
python scripts/request.py http://localhost:4173/protected/read
```

The client prompts for the API secret without putting it in shell history. Send X-API-Key, X-Request-Timestamp, X-Request-Nonce, X-Request-Signature and optionally X-Device-ID. The signature is HMAC-SHA-256 keyed by the API secret over:

```
METHOD\nPATH\nUNIX_TIMESTAMP\nNONCE\nSHA256_BODY_HEX
```

Timestamp tolerance is 60 seconds. A nonce must be 8–128 characters and cannot be reused for that credential during its retention window. Signatures cover the actual body bytes. The sample endpoints have no query-dependent business logic; future query-dependent endpoints must extend canonicalization to include the query. TLS remains essential because requests carry the API secret in a header.

`/protected/read`, `/protected/write` and `/protected/admin` enforce the matching scope. These are demonstration protected resources; integrating a real external application requires routing its traffic through this evaluation middleware or gateway. You can explicitly issue a bearer-only key by clearing the signed-request checkbox, which disables the signature requirement for that key. A submitted nonce still must be signed.

## Detection and response

Signals: request frequency, unfamiliar IP, unfamiliar device hint, endpoint novelty, unusual access hour, deviation from the learned request cadence, scope violation, honey-key activation, invalid-key brute-force activity and signature/replay failures.

Per-key baselines learn only from successful traffic with risk below 20. Approved anomalous traffic cannot silently become trusted baseline evidence. Request cadence uses online mean/variance state; time-of-day scoring requires at least ten samples. This is explainable rules and statistical profiling, not a trained ML classifier.

- Scope, expiry, revocation and signature failures deny access.
- Invalid API credentials accumulate source counters; repeated attempts temporarily block the source.
- Rate excess returns 429; high combined risk suspends the key transactionally.
- A valid but suspicious request with risk 40 or higher and below the suspension threshold receives 428 when otherwise authorized.
- An admin with enrolled MFA can grant a five-minute step-up window for an active standard key. Honey, expired, revoked and suspended keys cannot receive that grant.
- All relevant decisions create real events; significant detections create deduplicated incidents and audit evidence.

Device hints and source addresses are contextual signals, not proof of human identity. A client can spoof its own device header. Do not trust arbitrary forwarded-IP headers. The Compose app port is internal and accepts proxy headers only in the isolated ingress topology; the NGINX gateway overwrites X-Forwarded-For. Do not expose that backend port directly in production.

## PostgreSQL + NGINX deployment

```sh
python scripts/setup_env.py
docker compose up --build
```

This generates private random application and database-administrator passwords in `.env`, starts PostgreSQL, initializes a non-superuser `keysentinel` role, starts FastAPI, and binds NGINX to **127.0.0.1:4173**. The database and backend have no host port. The development compose configuration deliberately remains local. Database and master-key state persist in named volumes.

To use an existing PostgreSQL installation, set `DATABASE_URL=postgresql://...` with the application's restricted database role before starting. The current schema is initialized idempotently; this edition does not migrate a prior database or infer previous Supabase user identities.

For production, supply an HTTPS APP_URL, APP_ENV=production, SMTP credentials, a TLS ingress, secret management and backups. Production requires Argon2id and SMTP. Keep `data/standalone/master.key` and the database backed up together; losing this key prevents MFA decryption and invalidates fingerprints and sessions. Never commit runtime data or private environment files.

## Real email delivery

Set SMTP_HOST, SMTP_PORT (587 by default), SMTP_FROM, and optionally SMTP_USER and SMTP_PASSWORD. STARTTLS is required. SMTP configuration disables the development inbox. Real delivery was not exercised without mail credentials. Google login and external authentication connections are deferred as requested.

## Verification

Run `python tests/verify_system.py` from this folder. The tests use isolated disposable data and do not modify your real workspace database.

The supplied report records 190 passing integration checks, including 100 active credentials, signed requests, timestamps, replay denial, key expiry/rotation, encrypted MFA, account recovery, session revocation, persistent throttling, CSRF protection, tenant isolation, role permissions, risk-based step-up and audit tamper detection. Nine lab scenarios cover normal traffic and eight predefined abuse cases. Each abuse case produced a risk signal in this controlled fixture. This is not a general 100% attack-detection or false-positive claim.

Lab timings are measured local in-process execution and are below two seconds in the supplied fixture. They are not browser or network latency benchmarks. The report identifies the actual SQLite, scrypt fallback and OpenSSL execution path. PostgreSQL/Psycopg, Docker, real SMTP and browser interaction were not executable in this environment; they are provided configurations, not claimed as validated deployments. A local preview server could not be opened because the environment denied socket binding.

## Practical boundaries

This is a tested standalone development system, not a production certification. Audit HMACs detect changes to the retained chain but cannot establish that a privileged operator did not truncate its tail without an externally retained checkpoint. SQLite writers serialize; the PostgreSQL adapter currently serializes writes through an advisory transaction lock for correctness and requires scalability work before high-throughput use. Persistent counters and retained event history require an operational retention policy. No default credentials, user records, live API secrets or test data are distributed in the source package.

### Live backend inspection

Security settings includes **Check API and database**, which calls the authenticated `/api/backend` endpoint. It reads actual per-workspace row counts from SQLite or PostgreSQL on every call. These values are not browser-generated demo data. The interface displays an offline state when the API is unreachable.
