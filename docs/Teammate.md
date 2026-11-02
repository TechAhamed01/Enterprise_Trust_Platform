# Enterprise Trust Platform (ETP) — Teammate Onboarding & Contribution Guide

Welcome to the **Enterprise Trust Platform (ETP)** codebase! This guide contains everything you need to clone, set up, run, test, and contribute to the platform.

---

## 1. Project Overview & Architecture

ETP is a universal, tamper-evident security middleware designed to bridge enterprise applications with cryptographic trust cores and decentralized consensus ledgers.

```
                           +------------------------------------------+
                           |  System B: FinTech Banking App (Tkinter) |
                           |  (or any Enterprise App via etp-sdk)     |
                           +------------------------------------------+
                                                |
                                                | Standard SQL via ETP Proxy
                                                v
+------------------------+          +------------------------------------------+
|  System A: Trust Core  | <======= |       PostgreSQL Database (Port 5433)    |
|  FastAPI (Port 8001)   |   Proof  |  • bank_accounts    • wallets            |
|  & Hyperledger Fabric  |  Dispatch|  • transactions     • audit_logs (Atomic)|
+------------------------+          +------------------------------------------+
            ^                                           |
            | Revert / Alert                            | Scans every 2s
            |                                           v
+------------------------+          +------------------------------------------+
|   SOC Admin Dashboard  | <------- |       Autonomous Surveillance Monitor    |
|   Tkinter GUI          |          |       (scripts/run_db_monitor.py)        |
+------------------------+          +------------------------------------------+
```

### Core Components:
1. **System A (`system_a_trust_core/`)**:
   - FastAPI Security Gateway & Trust Core running on `http://localhost:8001`.
   - Ingests cryptographic proofs, validates SECP256k1 signatures, interfaces with Hyperledger Fabric ledger (or offline simulation), and manages security incidents.
   - Hosts the **SOC Admin Dashboard GUI** (`system_a_trust_core/app/ui/admin_dashboard.py`).
2. **System B (`system_b_fintech/`)**:
   - Multi-role desktop banking application built with Tkinter.
   - Features Customer, Operations, Compliance, and Admin workspaces.
   - Real-time balance updates and manual `🔄 Refresh` button.
3. **ETP Python SDK (`sdk_python/` -> `etp-sdk`)**:
   - PEP 249-compliant Database Connection Proxy (`ETPDatabaseProxy`).
   - Automatically intercepts mutating SQL queries, hashes state changes, signs proofs, and commits atomic audit records with zero changes to business logic.
4. **Autonomous Surveillance Engine (`scripts/run_db_monitor.py`)**:
   - Independent surveillance daemon continuously reconciling database tables (`bank_accounts`, `wallets`, `users`, `transactions`) against authoritative cryptographic audit records.
   - Detects out-of-band SQL balance tampering, ghost insertions, and row deletions within 2 seconds.

---

## 2. Prerequisites

Ensure you have the following installed on your machine:
- **Python**: Version `3.11` or `3.12` (Python 3.12 recommended).
- **Docker & Docker Compose**: For running PostgreSQL 17 and Redis 7.
- **Git**: For version control.
- **Tkinter**: Included by default in standard Python on Windows and macOS.
  - *On Ubuntu/Debian Linux*: Run `sudo apt-get install python3-tk`

---

## 3. Quickstart & Installation (Step-by-Step)

### Step 3.1: Clone the Repository
```powershell
git clone <repository-url>
cd Enterprise-Trust-Platform
```

### Step 3.2: Create and Activate Virtual Environment
- **Windows (PowerShell)**:
  ```powershell
  python -m venv venv
  .\venv\Scripts\Activate.ps1
  ```
- **macOS / Linux**:
  ```bash
  python3 -m venv venv
  source venv/bin/activate
  ```

### Step 3.3: Start Infrastructure Services (Docker)
Start the PostgreSQL and Redis containers in the background:
```powershell
docker compose up -d
```
*Port Allocations:*
- **PostgreSQL**: `localhost:5433` (maps to internal 5432).
  - DB Name: `etp_db` | User: `etp_admin` | Password: `etp_admin_password`
- **Redis**: `localhost:6379`

### Step 3.4: Install Python Dependencies & `etp-sdk`
Install all required packages from `requirements.txt`:
```powershell
pip install -r requirements.txt
```
> [!NOTE]
> `requirements.txt` includes `-e ./sdk_python`, which automatically installs the `etp-sdk` package in editable mode! Any changes you make inside `sdk_python/` will be reflected immediately.

### Step 3.5: Seed Clean Database Baseline
Run the reset utility to ensure the database and audit trail are at a clean, zero-discrepancy baseline:
```powershell
python scripts/reset_clean_baseline.py
```
*Expected Output:*
```text
[OK] SUCCESS: 100% CLEAN BASELINE ACHIEVED! Zero discrepancies across all tables.
```

---

## 4. How to Run the Platform (Live Multi-Terminal Setup)

To run the full platform locally, open **4 terminal tabs/windows** (all with `venv` activated):

### Terminal 1: System A Trust Core Backend (FastAPI)
```powershell
python -m uvicorn system_a_trust_core.app.main:app --host 0.0.0.0 --port 8001
```
- API Docs: `http://localhost:8001/docs`

### Terminal 2: Autonomous Surveillance Engine
```powershell
python scripts/run_db_monitor.py --interval 2
```
- Monitors `bank_accounts`, `wallets`, `users`, and `transactions` every 2 seconds.

### Terminal 3: SOC Admin Dashboard (Real GUI)
```powershell
python system_a_trust_core/app/ui/admin_dashboard.py
```
- Displays live incident alerts, forensic JSON diffs, ledger proof verification, and the **⚡ Revert to Last Valid State** button.

### Terminal 4: FinTech Banking Terminal (Real GUI)
```powershell
python system_b_fintech/app/main.py
```
- Opens the TrustBank desktop banking portal.

---

## 5. Demo Personas & Credentials

You can sign in to the FinTech Banking Terminal using the **DEVELOPMENT PERSONA SELECTOR** dropdown or these credentials:

| Persona | Role | Username | Password | Default Accounts |
| :--- | :--- | :--- | :--- | :--- |
| **Alice Vance** | Customer | `alice` | `DemoCustomer2026!#` | `ACC1023` ($10,000.00), `ACC1024` ($25,000.00) |
| **Bob Vance** | Customer | `bob` | `DemoCustomer2026!#` | `ACC2045` ($5,000.00) |
| **Sarah Ops** | Operations | `ops_sarah` | `DemoOps2026!#` | Operations portal |
| **Compliance Analyst** | Compliance | `analyst` | `DemoAnalyst2026!#` | Compliance ledger |
| **System Admin** | Administrator | `admin` | `DemoAdmin2026!#` | System admin portal |

---

## 6. How to Perform & Verify Security Attacks

### Scenario 1: Out-of-Band Direct SQL Tampering & One-Click Rollback
Simulate a rogue DBA altering an account balance directly in PostgreSQL:
1. Make sure Alice is logged in to the FinTech application (Savings: `$10,000.00`).
2. Run the tampering script:
   ```powershell
   python scripts/tamper_account.py ACC1023 99999
   ```
3. In **TrustBank FinTech UI**, click **`🔄 Refresh`** $\rightarrow$ Alice's balance instantly reflects the corrupted `$99,999.00`.
4. In **System A SOC Dashboard**, the monitor detects the attack within 2 seconds:
   - Row appears at the top: `ACC1023` `[OPEN]` (bold red).
   - Click the row to inspect the forensic JSON diff (Current: `$99,999.00` vs. Authoritative Audit: `$10,000.00`).
5. Click **"⚡ Revert to Last Valid State"** $\rightarrow$ Status changes to `[RESOLVED]`.
6. In **TrustBank FinTech UI**, click **`🔄 Refresh`** $\rightarrow$ Alice's balance instantly restores to **`$10,000.00`**!

### Scenario 2: Ghost Row Insertion (No Signed Proof)
Inject an unauthorized account without cryptographic trust anchoring:
```powershell
python scripts/inject_ghost.py insert ACC-GHOST-777 75000
```
- SOC Dashboard immediately flags an `UNAUTHORIZED_INSERT` on `bank_accounts:ACC-GHOST-777`.
- Clean up when done:
  ```powershell
  python scripts/inject_ghost.py clean ACC-GHOST-777
  ```

### Scenario 3: Complete Reset Utility
If you want to clear test data and return to a pristine zero-discrepancy state at any time:
```powershell
python scripts/reset_clean_baseline.py
```

---

## 7. Using `etp-sdk` in External Applications

Any application can achieve complete tamper detection with a **single line of code** using `ETPDatabaseProxy`:

```python
import psycopg2
from etp_sdk import ETPDatabaseProxy

# 1. Connect normally
raw_conn = psycopg2.connect(
    host="localhost", port=5433, dbname="etp_db",
    user="etp_admin", password="etp_admin_password"
)

# 2. Wrap connection with ETPDatabaseProxy
conn = ETPDatabaseProxy(raw_conn, client_id="my_enterprise_app", system_a_url="http://localhost:8001")

# 3. Use standard SQL (PEP 249 DB-API 2.0)
cur = conn.cursor()
cur.execute("UPDATE bank_accounts SET balance = balance + 100 WHERE account_id = %s", ("ACC1023",))
conn.commit()  # Atomically commits business data + signed cryptographic audit log
conn.close()
```

To see a cross-domain HRMS/Payroll demo:
```powershell
python examples/hrms_payroll_demo.py
```

---

## 8. Running the Automated Test Suites

ETP maintains a comprehensive, regression-tested automated test suite (319+ tests):

### Run Security & Surveillance Tests (Phases 16–20):
```powershell
python -m pytest tests/security -v
```

### Run All 319 Platform Tests:
```powershell
python -m pytest tests/ -q
```

---

## 9. Contribution Guidelines

When adding features or fixing bugs:

1. **Branching Strategy**:
   - Create a feature branch: `git checkout -b feature/your-feature-name`
   - Keep commits focused and descriptive.
2. **SDK & Database Integrity**:
   - If editing `sdk_python/`, remember it is installed in editable mode (`pip install -e sdk_python/`).
   - Do not bypass PostgreSQL foreign keys or the `audit_logs` table constraints.
3. **Preserve Documentation & Comments**:
   - Retain existing comments, docstrings, and type annotations across the codebase.
4. **Mandatory Test Verification**:
   - Always run `python -m pytest tests/security -v` and `python -m pytest tests/ -q` before opening a pull request.
   - All tests must pass with 0 failures.
5. **Clean Baseline Check**:
   - Run `python scripts/reset_clean_baseline.py` before pushing to ensure test state artifacts are cleaned up.

---

## 10. Troubleshooting FAQ

- **Port 5433 or 6379 already in use?**
  - Check running containers: `docker ps`. Stop conflicting services or update `docker-compose.yml`.
- **Tkinter window doesn't open on Linux / WSL?**
  - On Ubuntu: `sudo apt-get install python3-tk`.
  - On WSL2: ensure WSLg or an X-server (like VcXsrv) is running.
- **System A says "Connection Refused"?**
  - Verify Terminal 1 is running: `uvicorn system_a_trust_core.app.main:app --port 8001`.
- **Need help or have questions?**
  - Check the full documentation in [`docs/ETP_COMPLETE_PROJECT_GUIDE.md`](file:///c:/Enterprise-Trust-Platform/docs/ETP_COMPLETE_PROJECT_GUIDE.md).

