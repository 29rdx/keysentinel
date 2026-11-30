# Run the backend application

This is a Python/FastAPI server with persistent SQL storage. Opening an HTML file does not start it.

1. Extract this archive.
2. macOS: double-click **Start KeySentinel.command**. Windows: run **start.bat**. Linux: run **./start.sh**.
3. Keep that Terminal window open. The launcher installs missing basic dependencies and opens the dashboard after the backend and database are ready.
4. Create an account, confirm its development inbox code, then issue an API key or run an attack simulation.

- Dashboard: http://localhost:4173
- Actual backend health response: http://localhost:4173/api/health
- Interactive API request console: http://localhost:4173/docs
- API contract: http://localhost:4173/openapi.json

In Security settings, **Check API and database** shows actual database table record counts for your authenticated workspace. Credentials, authentication, permissions, encryption, risk scoring, incidents, profiles, and audit logic execute in the Python files under backend/. Frontend JavaScript only calls those APIs.

## Bennett University (CSET-213) Quantified Objectives Verification
Run the verification suites to test and prove the three course objectives:
- `python3 scripts/verify_objectives.py`: Verifies Objective 1, Objective 2, and Objective 3 with formal pass/fail outputs.
- `bash scripts/simulate_attacks.sh`: Runs live attack containment and proves detection-to-response latency is < 2.0s.
- `python3 tests/verify_full_backend.py`: Runs comprehensive 43-point test across all 15 tables and cryptographic modules.
- `python3 scripts/owasp_zap_scan.py`: Evaluates 100% compliance with OWASP API Security Top 10.


Local backend storage is `data/standalone/keysentinel.db`. Real SMTP email and PostgreSQL/Docker deployment require configuration; local development works with SQLite and a clearly labeled simulated mailbox. The verification report records 190 passing in-process backend checks. It does not claim a browser, SMTP or PostgreSQL deployment test.
