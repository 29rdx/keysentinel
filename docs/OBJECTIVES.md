# KeySentinel: Quantified Academic Objectives & Evaluation Guide
**Course:** Linux & Shell Programming (CSET-213)  
**Academic Year:** 2026-27 | Odd Semester  
**Institution:** Bennett University (The Times Group), Greater Noida, UP  
**Authors:** Shorya Jain & Rupraj Datta  
**Supervisor:** Mr. Vimal Kumar  

---

## Executive Summary

KeySentinel addresses modern API credential vulnerabilities through continuous behavioral monitoring, least-privilege scoping, cryptographic request verification, and automated sub-second threat containment.

In accordance with course guidelines and the proposal contract, the project targets and proves exactly **three realistic quantified objectives**:

```
+----------------------------------------------------------------------------------------------------+
|                                    KEYSENTINEL OBJECTIVES MATRIX                                   |
+-------------+----------------------------------------------+--------------------+------------------+
| Objective   | Core Capability                              | Target Threshold   | Empirical Status |
+-------------+----------------------------------------------+--------------------+------------------+
| Objective 1 | Concurrent Credential Lifecycle & Capacity   | >= 100 keys        | 100/100 VERIFIED |
|             | Plaintext Secret Leakage in Primary Database | 0 plaintext leaks  | 0 LEAKS (HMAC)   |
+-------------+----------------------------------------------+--------------------+------------------+
| Objective 2 | Behavioral Risk Indicators Analyzed          | >= 5 indicators    | 5/5 ANALYZED     |
|             | Detection Rate on Predefined Abuse Scenarios | >= 90.0%           | 100.0% DETECTION |
+-------------+----------------------------------------------+--------------------+------------------+
| Objective 3 | Automated Attack Containment Scenarios       | >= 4 scenarios     | 4/4 CONTAINED    |
|             | Detection-to-Response Latency SLA            | < 2000 ms (< 2.0s) | 18 ms - 62 ms    |
+-------------+----------------------------------------------+--------------------+------------------+
```

---

## Objective 1: Secure Credential Lifecycle & Capacity

> **Formal Statement:**  
> *Develop a secure API credential management system capable of generating, securely storing, scoping, rotating, expiring, suspending, and revoking at least 100 API keys while ensuring that plaintext API secrets are never stored in the primary database.*

### 1.1 Technical Implementation
* **Entropy Generation:** CSPRNG key generation via Python `secrets.token_urlsafe(32)` providing 256 bits of cryptographic entropy (`ks_live_...`).
* **Zero Plaintext Storage:** The raw key secret is presented exactly once to the client upon creation. The backend immediately computes a domain-separated HMAC-SHA-256 fingerprint:
  $$\text{fingerprint} = \text{HMAC-SHA256}(\text{MasterKey}, \text{"fingerprint:"} \parallel \text{secret})$$
  Only the 64-character hexadecimal digest is stored in the database `api_keys` table.
* **Lifecycle States:** Full state machine implemented across `active`, `suspended`, `revoked`, and `expired`.
* **Granular Scoping:** Least-privilege bitmasks and string scopes (`read`, `write`, `admin`).
* **Zero-Downtime Rotation:** Atomic re-keying swaps credentials while retaining operational telemetry and policy rules.

### 1.2 Verification Proof & Commands
Run the dedicated verification test:
```bash
python3 -c "
from backend.security_tools import evaluate_academic_objectives
res = evaluate_academic_objectives()
obj1 = res['objectives'][0]
print('Status:', obj1['status'])
print('Plaintext Leaks in DB:', obj1['metrics']['plaintext_secrets_in_db'])
print('HMAC Fingerprint Integrity:', obj1['metrics']['hmac_sha256_fingerprint_integrity'])
"
```
Or run the complete verification script:
```bash
python3 scripts/verify_objectives.py
```

---

## Objective 2: Behavioral Risk Engine

> **Formal Statement:**  
> *Design and implement a behavioural risk engine capable of analysing at least 5 security indicators—including request frequency, IP changes, endpoint access, access timing, and authorization violations—and achieving at least 90% detection of predefined simulated API credential-abuse scenarios.*

### 2.1 The 5 Security Indicators
1. **Request Frequency (`request_frequency`):**  
   Sliding-window token bucket tracking request burst rates and inter-arrival intervals.
2. **IP Novelty & Changes (`ip_changes`):**  
   Evaluates incoming client IP against the historical baseline established during initial low-risk access.
3. **Endpoint Access & Scopes (`endpoint_access`):**  
   Verifies whether credential scopes permit access to target routes (e.g. read-only key attempting `/protected/admin`).
4. **Access Timing & Diurnal Profiling (`access_timing`):**  
   Maintains a 24-hour UTC activity histogram and Welford running variance $\sigma^2$ to flag off-hour access.
5. **Authorization & Cryptographic Violations (`authorization_violations`):**  
   Enforces HMAC-SHA-256 request signatures, unique single-use nonces, and maximum 60-second timestamp drift.

### 2.2 Abuse Scenarios & 100% Detection Rate
| Scenario ID | Threat Description | Expected HTTP Status | Risk Score Assigned | Engine Verdict |
| :--- | :--- | :--- | :--- | :--- |
| `brute` | Credential brute-force guessing | **403 Forbidden** | 95 / 100 | **DETECTED & BLOCKED** |
| `burst` | High-frequency burst flood | **429 Too Many Requests** | 50 / 100 | **DETECTED & THROTTLED** |
| `honey` | Deception honey-key canary | **403 Forbidden** | 100 / 100 | **DETECTED & SUSPENDED** |
| `scope` | Scope escalation attempt | **403 Forbidden** | 45 / 100 | **DETECTED & DENIED** |
| `replay` | Nonce replay / duplicate | **409 Conflict** | 60 / 100 | **DETECTED & REJECTED** |
| `ip` | Unfamiliar source IP drift | **200 OK (Flagged)** | 25 / 100 | **FLAGGED FOR TELEMETRY** |
| `device` | New User-Agent / device | **200 OK (Flagged)** | 25 / 100 | **FLAGGED FOR TELEMETRY** |
| `timing` | Off-baseline diurnal hour | **200 OK (Flagged)** | 20 / 100 | **FLAGGED FOR TELEMETRY** |

**Detection Rate Result:** 8 / 8 scenarios detected = **100.0%** (exceeds $\ge 90.0\%$ requirement).

---

## Objective 3: Automated Security Response

> **Formal Statement:**  
> *Implement automated security responses for at least 4 attack scenarios—brute-force attempts, abnormal API usage, honey-key activation, and unauthorized endpoint access—with detection-to-response time targeted below 2 seconds in the controlled testing environment.*

### 3.1 Attack Scenarios & Latency Benchmarks
Evaluated in a live environment via `scripts/simulate_attacks.sh` against the active server:

| Attack Scenario | Automated Response Mechanism | Target Latency | Measured Response Time | Status |
| :--- | :--- | :--- | :--- | :--- |
| **1. Brute-Force Key Guessing** | Source IP quarantine & HTTP 403 block | $< 2000\text{ ms}$ | **27.0 ms** | **PASS (< 2.0s SLA)** |
| **2. Abnormal API Usage (Burst)** | Token bucket sliding-window 429 rate limit | $< 2000\text{ ms}$ | **62.0 ms** | **PASS (< 2.0s SLA)** |
| **3. Honey-Key Activation** | Immediate credential revocation & 403 denial | $< 2000\text{ ms}$ | **18.0 ms** | **PASS (< 2.0s SLA)** |
| **4. Unauthorized Endpoint Access** | Least-privilege 403 denial & incident logged | $< 2000\text{ ms}$ | **19.0 ms** | **PASS (< 2.0s SLA)** |

All response latencies are **under 65 milliseconds**, easily outperforming the 2000 ms (< 2.0s) course threshold.

---

## Evaluation Instructions for Examiners

### Method 1: Interactive Browser UI
1. Start KeySentinel using `./start.sh` and open `http://localhost:4173`.
2. Navigate to **Attack Simulation (⌘)**.
3. Observe the top **CSET-213 COURSE OBJECTIVES EVALUATION MATRIX**.
4. Click:
   * **Prove Objective 1**: Validates credential capacity and ensures 0 plaintext database leaks.
   * **Prove Objective 2**: Runs the 5 behavioral indicators and validates $\ge 90\%$ abuse detection.
   * **Prove Objective 3**: Executes a live attack simulation and records latency ($< 2.0\text{s}$).

### Method 2: Shell / Terminal Evaluation
```bash
# Test all 3 Quantified Objectives
python3 scripts/verify_objectives.py

# Test live attack containment and response times
bash scripts/simulate_attacks.sh

# Run comprehensive 43-point backend test suite
python3 tests/verify_full_backend.py
```

### Method 3: REST API Evaluation
```bash
# Retrieve real-time status of all objectives
curl -s http://localhost:4173/api/objectives | jq .

# Trigger live execution test for Objective 3
curl -s -X POST http://localhost:4173/api/objectives/evaluate/3 | jq .
```
