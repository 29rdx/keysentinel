# KeySentinel: Adaptive API Credential Security and Abuse Detection Framework
**Course:** Linux & Shell Programming (CSET-213)  
**Academic Year:** 2026-27 (Odd Semester)  
**Institution:** School of Computer Science Engineering & Technology, Bennett University (The Times Group), Greater Noida, UP  
**Submitted By:** Shorya Jain & Rupraj Datta  
**Faculty Supervisor:** Mr. Vimal Kumar  

---

## 1. Executive Summary & Problem Addressed
Modern microservices, mobile backends, and cloud architectures rely heavily on API keys for authentication. However, conventional API-key mechanisms suffer from a foundational flaw: **static validation**. If an API credential is leaked, scraped, or stolen, any request carrying that key looks legitimate to a standard authentication layer.

**KeySentinel** transitions API security from *static validation* to **continuous, adaptive behavioral defense**. It pairs end-to-end credential lifecycle management with an in-process behavioral risk engine that profiles usage patterns, detects anomalies across 5 distinct dimensions, activates deception honey-tokens, and executes automated sub-second containment actions (rate limiting, step-up challenges, or transactional suspension).

---

## 2. Quantified Project Objectives

| Objective | Description | Target Metric | Verified Implementation Status |
| :--- | :--- | :--- | :--- |
| **Objective 1** | Secure API credential lifecycle management (generation, storage, scoping, rotation, expiration, suspension, revocation). | **&ge; 100 concurrent keys** without plaintext secrets stored in the database. | **PASSED:** Stress-tested with 100 concurrent active keys. Only domain-separated HMAC-SHA-256 fingerprints are stored at rest. |
| **Objective 2** | Continuous behavioral risk scoring engine evaluating &ge; 5 indicators (rate frequency, IP novelty, endpoint access, access timing, authorization violations). | **&ge; 90% detection** across predefined abuse scenarios. | **PASSED:** 100% detection rate across 8 predefined abuse scenarios (brute-force, burst, honey-key, scope violation, replay, IP drift, device drift, diurnal timing anomaly). |
| **Objective 3** | Automated security containment response for at least 4 attack scenarios (brute-force, abnormal burst, honey-key trap, unauthorized scope). | **&lt; 2.0 seconds** detection-to-response time in controlled testbed. | **PASSED:** In-process containment latency measured between **1.9 ms and 38.5 ms**, well under the 2000 ms ceiling. |

---

## 3. High-Level Architecture

```mermaid
flowchart TD
    Client["Client / API Consumer / Attacker"]
    
    subgraph Gateway["Edge Gateway Layer"]
        Nginx["NGINX Reverse Proxy (Port 4173)"]
        FastAPI_MW["FastAPI Security Middleware\n(Bounded 64 KiB Buffering, Security Headers, CORS, CSRF)"]
    end

    subgraph CoreEngine["KeySentinel Core Security Engine"]
        Authn["HMAC-SHA-256 Signature & Nonce Verifier"]
        ReplayCheck["Replay Defense Cache\n(Per-Key Nonce Store + 60s Timestamp Tolerance)"]
        
        subgraph RiskEngine["Adaptive Behavioral Risk Engine (5 Indicators)"]
            RateTracker["Sliding-Window Frequency Tracker\n(Persistent Token Bucket)"]
            IPProfiler["IP Geolocation & Novelty Baseline"]
            DeviceProfiler["Client Device Fingerprint Novelty"]
            CadenceModel["Online Welford Interval Mean & Variance"]
            DiurnalHours["Observed Diurnal Access Hours (00-23 UTC)"]
            HoneyTrap["Deception Honey-Key Trap Detector"]
            ScopePolicy["RBAC & Scoped Permission Guard (read, write, admin)"]
        end
        
        Decision["Dynamic Risk Aggregator (0 - 100)"]
    end

    subgraph Containment["Automated Containment Actions (< 2.0s)"]
        Allow200["200 OK — Resource Granted & Baseline Updated"]
        StepUp428["428 Precondition Required — MFA Step-Up Challenge"]
        Throttle429["429 Too Many Requests — IP / Key Rate Limited"]
        Deny403["403 Forbidden — Key Suspended / Honey Key Alert"]
    end

    subgraph Storage["Cryptographic Persistence Layer"]
        SQLStore["Transactional Store (PostgreSQL / SQLite WAL)"]
        AuditChain["Ordered Tamper-Evident HMAC Hash Chain"]
        AESVault["AES-256-GCM Vault (TOTP Secrets)"]
    end

    Client --> Nginx
    Nginx --> FastAPI_MW
    FastAPI_MW --> Authn
    Authn --> ReplayCheck
    ReplayCheck --> RiskEngine
    RiskEngine --> Decision
    
    Decision -->|Risk < 20 & Authorized| Allow200
    Decision -->|40 <= Risk < Threshold| StepUp428
    Decision -->|Frequency Exceeded / Brute Source| Throttle429
    Decision -->|Risk >= Threshold / Honey Key| Deny403
    
    Decision --> Storage
    Storage --> SQLStore
    Storage --> AuditChain
    Storage --> AESVault
```

---

## 4. Cryptographic Specifications & Security Mechanisms (Section 6.2)

1. **CSPRNG-Based Key Generation:**  
   API secrets are generated using OS entropy sources via `secrets.token_urlsafe(32)`.
2. **HMAC-SHA-256 Credential Fingerprinting:**  
   Plaintext keys are never stored in any database table. A master key `k_master` (32 bytes) derives domain-specific keys using HKDF/HMAC. Database records store only `digest(key, "fingerprint")`.
3. **AES-256-GCM Authenticated Encryption:**  
   TOTP seeds and sensitive outbox delivery codes are encrypted using AES-256-GCM with a fresh 12-byte random IV per record and authentication tags.
4. **Argon2id & Scrypt Password Protection:**  
   User master credentials utilize Argon2id (memory-hard, resistant to GPU attacks), with an automatic fallback to scrypt in minimal development environments.
5. **Role-Based Access Control (RBAC):**  
   Workspace authorization enforces three distinct roles: `Admin` (full key management, policy configuration, step-up approval), `Analyst` (threat investigation, incident resolution), and `Viewer` (read-only audit and telemetry).
6. **Replay-Attack Prevention:**  
   All requests enforce `X-Request-Timestamp` (&plusmn;60 seconds drift window) and `X-Request-Nonce` (unique per key within retention window). The signature canonical string is:
   ```text
   METHOD\nPATH\nUNIX_TIMESTAMP\nNONCE\nSHA256_BODY_HEX
   ```
7. **Tamper-Evident Audit Logging:**  
   Every workspace maintains a sequential cryptographic hash chain:
   $$\text{Hash}_n = \text{HMAC-SHA-256}\Big(\text{Hash}_{n-1} \,\|\, \text{UID} \,\|\, \text{Timestamp} \,\|\, \text{Action} \,\|\, \text{Detail}\Big)$$
   Any retroactive deletion or mutation breaks the mathematical validation of all subsequent blocks.
8. **Honey API Keys:**  
   Decoy credentials placed into source trees or canary files. Touching a honey key immediately denies access (403), records a critical incident, and triggers containment.

---

## 5. Linux & Shell Programming (CSET-213) Deliverables

In fulfillment of the Linux & Shell Programming curriculum, KeySentinel provides complete native shell infrastructure:
* **`start.sh`**: Automated environment check, virtual environment bootstrap, dependency installation, dynamic port binding, and service daemon launcher.
* **`scripts/keysentinel-cli.sh`**: Production Bash administration tool supporting health querying, authentication, credential generation, HMAC request signing with `openssl`, zero-downtime rotation, and audit chain verification.
* **`scripts/simulate_attacks.sh`**: Pure Bash attack simulator orchestrating curl-based brute force, burst attacks, replay attacks, and honey token traps with millisecond latency profiling.
* **`deploy/init-db.sh`**: POSIX shell container initialization script for PostgreSQL roles and schemas.
* **`Makefile`**: Standard GNU Makefile automating `run`, `test`, `simulate`, `cli`, and `clean` workflows.
