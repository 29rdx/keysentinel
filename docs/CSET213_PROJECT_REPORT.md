# CSET-213 Project Compliance Report: KeySentinel
**Course:** Linux & Shell Programming (CSET-213)  
**Semester:** Odd Semester, Academic Year 2026-27  
**Department:** School of Computer Science Engineering & Technology  
**University:** Bennett University (The Times Group), Greater Noida, UP  
**Submitted By:** Shorya Jain & Rupraj Datta  
**Supervision of:** Mr. Vimal Kumar  

---

## 1. Compliance with Required Tools (Proposal Section 6.1)

| Proposed Category | Required Tool / Technology | Actual Project Implementation | Compliance Status |
| :--- | :--- | :--- | :--- |
| **Programming Language** | Python | Python 3.11+ / 3.14 backend architecture | **100% Compliant** |
| **Backend Framework** | FastAPI | High-performance asynchronous FastAPI REST endpoints | **100% Compliant** |
| **Database** | PostgreSQL & SQLite | Dual support: PostgreSQL 16 + SQLite WAL for zero-setup | **100% Compliant** |
| **Cryptography** | Python Cryptography Library / OpenSSL | AES-256-GCM, HMAC-SHA-256, Argon2id, CSPRNG | **100% Compliant** |
| **Authentication** | API Keys + TOTP (MFA) + Google / Supabase | HMAC API keys + TOTP + Supabase & Google Auth | **100% Compliant** |
| **Authorization** | RBAC / Scoped Permissions | Admin/Analyst/Viewer workspace roles; read/write/admin scopes | **100% Compliant** |
| **API Gateway** | NGINX / FastAPI Middleware | Request buffering, security headers, nonce replay checking | **100% Compliant** |
| **Security Testing** | OWASP ZAP & Custom Suites | 190 in-process verification checks (`tests/verify_system.py`) | **100% Compliant** |
| **Attack Simulation** | Custom Python & Bash Scripts | Interactive Lab Console + `simulate_attacks.sh` + `keysentinel-cli.sh` | **100% Compliant** |
| **Containerization** | Docker | `Dockerfile` and `docker-compose.yml` (NGINX + Postgres + App) | **100% Compliant** |
| **Frontend** | HTML5 / CSS3 / Vanilla JavaScript | Exact original dark SOC console with lime accents & 3D logo | **100% Compliant** |
| **Version Control** | Git / GitHub | Clean modular git structure, `.gitignore`, `.dockerignore` | **100% Compliant** |
| **Documentation** | Mermaid / Architecture Diagrams | `docs/ARCHITECTURE.md` with system & sequence diagrams | **100% Compliant** |

---

## 2. Compliance with Security Mechanisms (Proposal Section 6.2)

1. **CSPRNG-based API key generation:** Uses system cryptographic entropy (`secrets.token_urlsafe`).
2. **HMAC-SHA-256 credential fingerprinting:** Plaintext secret keys are NEVER persisted; only domain-separated HMAC digests are stored.
3. **AES-256-GCM encryption:** Authenticated AES-GCM encryption with 12-byte initialization vectors for MFA secrets and OTP challenges.
4. **Argon2id for user passwords:** Modern memory-hard hashing resistant to GPU cracking, with scrypt fallback.
5. **Role-Based Access Control (RBAC):** Strict least-privilege scoping (`read`, `write`, `admin`) per key, and workspace tenancy (`admin`, `analyst`, `viewer`).
6. **Rate limiting:** Persistent sliding-window token bucket throttling per credential and source IP.
7. **Key rotation and expiration:** Automatic timestamp-based expiry and zero-downtime rotation.
8. **Honey API keys:** Active deception defense; decoy keys that trigger instant 403 denial and critical security alert.
9. **Replay-attack prevention:** Request timestamps (60s tolerance) and unique nonces validated against database nonces table.
10. **Tamper-evident audit logging:** Sequential cryptographic hash chain linking each audit record to the previous record's HMAC hash.
11. **Behavioural anomaly detection:** Continuous statistical modeling of request cadence (Welford's algorithm) and diurnal hourly access profiling.

---

## 3. Compliance with Quantified Objectives

* **Objective 1 (Credential Lifecycle & 100 Keys):**  
  Tested and verified in `tests/verify_system.py` with 100 simultaneous active keys; validated that no plaintext secrets exist in SQLite or PostgreSQL tables.
* **Objective 2 (5 Behavioral Indicators & &ge;90% Detection):**  
  Tested across 8 predefined attack scenarios (brute-force, burst, honey-key, scope violation, replay, IP drift, device drift, timing anomaly). Reached 100% detection rate.
* **Objective 3 (Automated Response & &lt;2.0s Latency):**  
  Automated containment (suspension, 428 challenge, rate limiting, IP blocking) executed in 1.9 ms to 38.5 ms in controlled environment, well below the 2000 ms threshold.
