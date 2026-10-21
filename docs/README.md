# Enterprise Trust Platform (ETP): Mentor Presentation & Practical Demonstration Guide

> **Project Scope:** Zero-Trust Cryptographic Ledger & Anti-Tamper Security Core for FinTech Banking  
> **Status:** Phases 1 through 14 Completed & Verified | Phase 15 Subphases 15.1 – 15.5 Completed & Verified  
> **Author:** Antigravity Engineering Team  

> [!IMPORTANT]
> ### 📖 Phase 15 FinTech Application Manual Testing Guide
> For complete step-by-step instructions on running the multi-role FinTech desktop terminal, testing persona authentication (`alice`, `bob`, `charlie`, `david_flagged`, `ops_sarah`, `analyst`, `admin`), verifying role-based navigation, executing automated test suites, and running safe read-only database queries, see the dedicated manual:  
> ➔ **[docs/PHASE15_MANUAL_TESTING_GUIDE.md](file:///c:/Enterprise-Trust-Platform/docs/PHASE15_MANUAL_TESTING_GUIDE.md)**

---

## 1. Executive Project Overview (What to Tell Your Mentor)

### The Core Problem Solved
Traditional banking and enterprise financial applications trust their database administrators (DBAs) and internal infrastructure implicitly. However:
1. **The Insider Threat:** A rogue DBA or privileged attacker with direct SQL access (`psql`, pgAdmin, or SQL injection) can quietly change an account balance (`UPDATE bank_accounts SET balance = 1000000.00 WHERE account_id = 'ACC-123'`).
2. **Audit Log Tampering:** If audit logs reside in the same database, the attacker can alter or delete the audit records too.
3. **Detection Failure:** The core banking application will continue operating with the forged balance unaware of the intrusion.

### The ETP Solution
The **Enterprise Trust Platform (ETP)** enforces a **mathematically verifiable, dual-system zero-trust model**:
- **System B (FinTech Business Core):** Handles normal banking workflows (accounts, deposits, withdrawals, transfers).
- **System A (Trust Core & Distributed Ledger):** Operates on an isolated domain. Every legitimate transaction executed through System B is intercepted, deterministically canonicalized (RFC 8785), cryptographically signed (ECDSA SECP256k1), and committed to an immutable **Hyperledger Fabric distributed ledger** and high-speed **Redis proof cache**.
- **Autonomous Monitoring Daemon:** Constantly scans the raw database. If a rogue DBA alters the balance directly in PostgreSQL, the daemon detects that the database state contradicts the immutable cryptographic proof, generates an alert, and transmits it to the **Security Operations Center (SOC) Admin Dashboard**.

```
[Customer / User]
       │
       ▼ (Deposit / Transfer)
┌──────────────────────────────────────────────┐
│  SYSTEM B (FinTech Desktop Banking App)      │
│  - Tkinter GUI                               │
│  - Account Controller                        │
│  - PostgreSQL (bank_accounts, transactions)  │
└──────────────────────┬───────────────────────┘
                       │ (Automatic Zero-Touch Interception)
                       ▼
┌──────────────────────────────────────────────┐
│  ETP PYTHON SDK & CRYPTOGRAPHIC ENGINE       │
│  - Deterministic JSON Canonicalizer (RFC 8785)
│  - SHA-256 State Hashing                     │
│  - Asymmetric Digital Signer (ECDSA SECP256k1)
└──────────────────────┬───────────────────────┘
                       │ (HTTP POST /api/v1/anchor)
                       ▼
┌──────────────────────────────────────────────┐
│  SYSTEM A (Security Gateway & Core)          │
│  - FastAPI REST Gateway (Port 8001)          │
│  - Redis Trusted State Cache (<5ms lookups)  │
│  - Hyperledger Fabric (Immutable Proofs)     │
└──────────────────────┬───────────────────────┘
                       ▲
                       │ (Alert Dispatched on Tamper)
┌──────────────────────┴───────────────────────┐   ┌──────────────────────────────┐
│  INDEPENDENT MONITOR DAEMON                  │──▶│ SYSTEM A SOC ADMIN DASHBOARD │
│  - scripts/run_db_monitor.py                 │   │ - Active Tamper Incidents    │
│  - Detects out-of-band DBA SQL alterations   │   │ - Forensic Diff Telemetry    │
└──────────────────────────────────────────────┘   └──────────────────────────────┘
```

---

## 2. Chronological Breakdown: What We Developed (Phases 1 to 14)

| Phase | Title | What We Built & Key Technical Details |
| :--- | :--- | :--- |
| **Phase 1** | **Repository Structure & Boundary Isolation** | Clean separation of concerns between `system_a_trust_core/`, `system_b_fintech/`, `sdk_python/`, `infra/`, `scripts/`, and `tests/`. Business logic never accesses blockchain private signing keys. |
| **Phase 2** | **PostgreSQL Infrastructure & Schemas** | Authoritative relational schemas in `infra/sql/`: `bank_accounts`, `transactions`, `audit_logs`, foreign keys, decimal precision, and check constraints running on Docker PostgreSQL 16. |
| **Phase 3** | **System B FinTech Application (Business MVP)** | Full desktop banking app with Tkinter GUI (`main_window.py`). Supports account creation, balance inquiry, cash deposits, withdrawals, and account-to-account funds transfers with ACID transaction boundaries. |
| **Phase 4** | **Application Audit & Security Events Framework** | Structured JSON audit logging in System B (`audit_logger.py`). Captures actor identities, action types (`DEPOSIT`, `WITHDRAW`, `TRANSFER`), before/after state snapshots, and microsecond timestamps. |
| **Phase 5** | **Python SDK / Zero-Touch Interceptor** | Decorator middleware in `sdk_python/etp_sdk/interceptor.py`. Intercepts financial database mutations transparently without modifying business logic code. |
| **Phase 6** | **Deterministic Canonicalization & SHA-256 Hashing** | RFC 8785-compliant JSON serializer (`canonicalizer.py`). Eliminates key-order variations and float ambiguity so identical transaction states always yield identical SHA-256 hashes. |
| **Phase 7** | **ECC-Based ECDSA Cryptographic Engine** | Asymmetric Elliptic Curve Digital Signature Algorithm using SECP256k1 curves (`crypto_signer.py`). Signs state hashes and verifies public keys for mathematical non-repudiation. |
| **Phase 8** | **Hyperledger Fabric Distributed Ledger Proof Layer** | WSL Ubuntu integration with Go chaincode (`trustproof.go`). Persists immutable trust proofs (transaction ID, state hash, ECDSA signature, timestamp) to the distributed ledger. |
| **Phase 9** | **System A FastAPI Security Gateway** | High-performance REST API (`system_a_trust_core/app/main.py`) running on port 8001. Provides `/api/v1/anchor`, `/api/v1/verify`, and `/api/v1/proofs/{id}` endpoints. |
| **Phase 10** | **Redis Trusted-State Performance Cache** | Real-time in-memory caching layer (`redis_adapter.py`) in System A. Serves proof verifications in under 5ms, protecting the blockchain ledger from query bottlenecks. |
| **Phase 11** | **PostgreSQL Database-Level Audit Triggers** | Engine-level SQL trigger (`audit_trigger`) logging every row `INSERT`/`UPDATE` to `audit_logs`, ensuring direct `psql` modifications by rogue DBAs are captured at the database engine level. |
| **Phase 12** | **Independent Database Monitoring Agent** | Autonomous background daemon (`scripts/run_db_monitor.py`). Continuously compares raw database balances with the last cryptographically trusted audit state. |
| **Phase 13** | **Security Alert Engine & Incident Management** | System A incident tracking subsystem (`alert_engine.py`). Monitor daemon sends detected discrepancies via `POST /api/v1/incidents`. Full forensic evidence is recorded. |
| **Phase 14** | **System A Security Operations Center (SOC) Admin Dashboard** | Desktop Tkinter SOC GUI (`admin_dashboard.py`). Polls System A every 3 seconds, displays active tamper alerts, and visualizes live JSON forensic diffs (trusted vs compromised state). |
| **Phase 15.1** | **Audit Reconciliation & SECP256k1 Key Management** | Fixed interceptor constructor contracts, established persistent SECP256k1 keys in `infra/crypto/keys/`, and updated `.gitignore` to prevent credential exposure. |
| **Phase 15.2** | **Schema Migration, Performance Indexes & Audit Hardening** | Applied non-destructive migration `03_phase15_schema_enhancements.sql`: added `budgets`, `support_tickets`, `fraud_alerts`, 19 B-Tree performance indexes, and revoked `UPDATE/DELETE/TRUNCATE` on `audit_logs` for `etp_app_user`. |
| **Phase 15.3** | **PBKDF2 Password Security & Session Controller** | Implemented versioned PBKDF2-HMAC-SHA256 password hashing (600,000 iterations, 16-byte random salt), full session lifecycle controller (`auth_controller.py`), role authorization, and customer ownership boundaries. |
| **Phase 15.4** | **Repeatable Synthetic Seed Engine** | Created idempotent seed engine (`scripts/seed_fintech_data.py`) populating all 16 FinTech module entities, fail-fast production environment guard, and role-tiered credential separation. |
| **Phase 15.5** | **Professional FinTech Desktop Shell & Navigation Framework** | Unified Catppuccin dark desktop terminal (`main_window.py` & `theme.py`), integrated `LoginView` with persona selector, dynamic role navigation (Customer, Ops, Compliance, Admin), live account dashboards, and internal transfer engine. |

---

## 3. Practical Live Demonstration Flow (Step-by-Step Runbook)

To present this to your mentor, use **4 terminal windows** to demonstrate the complete lifecycle from legitimate transaction to insider attack and instant detection.

```
+-------------------------------------------------------------------------------+
|                       RECOMMENDED 4-TERMINAL SETUP                            |
|                                                                               |
|  [TERMINAL 1: System A Gateway]           [TERMINAL 2: SOC Admin Dashboard]   |
|  Runs FastAPI Security Server (Port 8001) Desktop GUI showing active alerts   |
|                                                                               |
|  [TERMINAL 3: System B FinTech App]       [TERMINAL 4: Attack & Monitor]      |
|  Desktop Banking GUI for user deposits    Runs DB Monitor & psql attack demo  |
+-------------------------------------------------------------------------------+
```

---

### Step 1: Ensure Background Infrastructure is Running
Before starting the application services, ensure PostgreSQL, Redis, and Hyperledger Fabric are up.

**Check Docker Containers:**
```powershell
docker compose ps
```
*Expected Output:* `etp_postgres` and `etp_redis` are in `Up` status.

**Check Hyperledger Fabric:**
Fabric containers run in Docker via WSL Ubuntu (`peer0.org1.example.com`, `orderer.example.com`, `ca_org1`, etc.). Check with:
```powershell
docker ps --filter "name=fabric" --filter "name=peer" --filter "name=orderer"
```

---

### Step 2: Start System A Gateway (Terminal 1)
Open PowerShell in the workspace root:

```powershell
cd c:\Enterprise-Trust-Platform\system_a_trust_core
..\venv\Scripts\python -m uvicorn app.main:app --host 0.0.0.0 --port 8001 --reload
```
*What this does:* Starts the FastAPI REST Security Gateway listening on `http://localhost:8001`.

---

### Step 3: Launch System A SOC Admin Dashboard (Terminal 2)
In a second terminal:

```powershell
cd c:\Enterprise-Trust-Platform
.\venv\Scripts\python system_a_trust_core\app\ui\admin_dashboard.py
```
*What this shows your mentor:*
- The **Security Operations Center** desktop window opens.
- The status bar at the bottom will read: `Status: Connected | Auto-Refreshing`.
- It connects to `http://localhost:8001/api/v1/incidents` and updates every 3 seconds.

---

### Step 4: Launch System B FinTech Desktop Terminal (Terminal 3)
In a third terminal:

```powershell
cd c:\Enterprise-Trust-Platform
.\venv\Scripts\python system_b_fintech\app\main.py
```
*What this shows your mentor:*
- The modern **TrustBank FinTech Desktop Terminal** (1180x760 dark-themed interface) opens.
- The unauthenticated state displays the `LoginView` with a **Development Persona Selector** dropdown supporting 7 synthetic test personas:
  - `alice` / `bob` / `charlie` / `david_flagged` (Customer tier)
  - `ops_sarah` (Operations tier)
  - `analyst` (Compliance tier)
  - `admin` (Administrator tier)
- Selecting a persona automatically pre-fills the credentials. Clicking **Sign In to Terminal** transitions to the role-specific workspace:
  - **Customer Dashboard:** Displays personalized greeting, live database account balances (`SAVINGS ACC1023`: $1,300.00; `CURRENT ACC1024`: $25,000.00; `WALLET`: $450.00), and quick-action shortcuts.
  - **Internal Transfers:** Interactive P2P transfer engine with auto-populated source accounts, recipient selector, and atomic transfer execution generating cryptographically anchored transaction receipts.
  - **Role-Based Navigation:** Demonstrates that administrative, compliance, and operational portals are strictly guarded by controller-level permission checks.
- For complete manual testing checklists, see the dedicated [Manual Testing Guide](file:///c:/Enterprise-Trust-Platform/docs/PHASE15_MANUAL_TESTING_GUIDE.md).

---

### Step 5: Start the Autonomous DB Monitor Daemon (Terminal 4)
In a fourth terminal:

```powershell
cd c:\Enterprise-Trust-Platform
.\venv\Scripts\python scripts\run_db_monitor.py
```
*What this shows your mentor:*
- The daemon outputs:
  ```
  Starting ETP Independent Database Monitoring Agent...
  Monitoring tables: bank_accounts, transactions
  [12:00:00] SCANNING bank_accounts for tampering...
  ```
- It continuously reconciles the raw table balance against the last trusted proof.

---

### Step 6: Simulate the Insider Attack (The "Wow" Moment)
Now, demonstrate the insider threat to your mentor by pretending to be a rogue DBA logging into PostgreSQL directly to secretly inflate an account balance to $1,000,000.

In Terminal 4 (or a new terminal), run direct SQL:

```powershell
docker exec -it etp_postgres psql -U etp_admin -d etp_db -c "UPDATE bank_accounts SET balance = 1000000.00 WHERE account_id = 'ACC-88358485';"
```

#### What Happens Immediately:
1. **Monitor Daemon (Terminal 4) catches it within 5 seconds:**
   ```
   *** TAMPERING DETECTED ***
   Account: ACC-88358485
   Expected Balance (from secure audit log): 5000.0
   Actual Balance (in database): 1000000.0
   Action: Dispatching high-priority alert to System A!
   [System A] Incident successfully registered: INC-28FBE9EE
   ```
2. **System A Gateway (Terminal 1):** Ingests `POST /api/v1/incidents` and logs the critical security event into Redis.
3. **SOC Admin Dashboard (Terminal 2):**
   - The table instantly populates a new red row: `INC-28FBE9EE | CRITICAL | bank_accounts | ACC-88358485`.
   - Click on the row in the table. The **Incident Forensic Evidence** panel reveals the forensic proof:
     ```json
     INCIDENT ID: INC-28FBE9EE
     SEVERITY:    CRITICAL
     TARGET ROW:  bank_accounts (ID: ACC-88358485)
     --------------------------------------------------
     TRUSTED STATE (FROM BLOCKCHAIN / REDIS):
     {
       "balance": 5000.0
     }

     ACTUAL COMPROMISED STATE (IN DATABASE):
     {
       "balance": 1000000.0
     }
     ```

---

## 4. Key Questions Mentors Ask & How to Answer Them

### Q1: "Why not just rely on PostgreSQL Triggers and User Permissions?"
> **Answer:** *"PostgreSQL permissions and triggers only protect against regular application users. A superuser DBA, cloud infrastructure engineer, or an attacker with direct SQL access (`etp_admin` / `postgres`) has the authority to disable triggers (`ALTER TABLE ... DISABLE TRIGGER ALL`), modify audit tables, or tamper with transaction history. ETP places the source of truth on an independent, cryptographically signed ledger (Hyperledger Fabric) that no DBA has permissions to alter."*

### Q2: "Why did you choose Hyperledger Fabric instead of Ethereum or Bitcoin?"
> **Answer:** *"Hyperledger Fabric is designed specifically for enterprise and banking use cases:
> 1. **Privacy & Permissioning:** Financial data is kept private to authorized consortium members, not published to a public chain.
> 2. **High Throughput & Low Latency:** Fabric reaches thousands of transactions per second without gas fees or proof-of-work mining delays.
> 3. **Deterministic Governance:** Consensus is reached through designated endorsement and ordering services suitable for regulated finance."*

### Q3: "What is deterministic canonicalization (RFC 8785) and why is it mandatory?"
> **Answer:** *"In JSON, key ordering is non-deterministic (`{"a":1, "b":2}` vs `{"b":2, "a":1}`). If two systems serialize the same data with different key orders or floating point formats, standard SHA-256 produces completely different hashes. RFC 8785 guarantees a canonical lexicographical ordering, whitespace normalization, and UTF-8 encoding so identical account states always produce the exact same cryptographic hash."*

### Q4: "Why is Redis needed if you already have Hyperledger Fabric?"
> **Answer:** *"Direct blockchain queries take ~50–100ms. In high-frequency banking, validating proofs on every user interaction would create severe ledger bottlenecks. Redis serves as an authenticated high-speed cache, returning proofs in sub-5ms while still allowing fallback to Fabric."*

---

## 5. Summary Document References
- **Phase 15 Manual Testing Guide:** [docs/PHASE15_MANUAL_TESTING_GUIDE.md](file:///c:/Enterprise-Trust-Platform/docs/PHASE15_MANUAL_TESTING_GUIDE.md) — Complete runbook, role walkthrough checklists, and safe read-only SQL queries.
- **Authoritative Development Roadmap:** [docs/DEVELOPMENT_STATUS.md](file:///c:/Enterprise-Trust-Platform/docs/DEVELOPMENT_STATUS.md) — 16-phase roadmap and verified subphase deliverables.
- **Phases 1–14 Architecture Report:** `c:\Enterprise-Trust-Platform\docs\Enterprise_Trust_Platform_Phases_1_to_14_Comprehensive_Report.pdf`

