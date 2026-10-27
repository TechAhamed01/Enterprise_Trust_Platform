# Enterprise Trust Platform (ETP) — Phase 15 Manual Testing Guide

> **Target Scope:** Phase 15: Full FinTech Module Expansion (Subphases 15.1 – 15.5)  
> **Environment:** Windows 11 / PowerShell 7+ | Python 3.12.9 | PostgreSQL 17 (Docker Port 5433)  
> **Document Status:** Authoritative Runbook & Verification Manual  

---

## 1. Prerequisites and Safety Guidelines

### A. Environment Requirements
- **Operating System:** Windows 10/11 with PowerShell
- **Python Runtime:** Python `3.12.9` installed and verified
- **Docker Engine:** Running Docker Desktop with active containers:
  - `etp_postgres` (PostgreSQL 17 Alpine on host port `5433`)
  - `etp_redis` (Redis 7 Alpine on host port `6379`)
- **System A Gateway:** Running on `http://localhost:8001` (FastAPI REST service)

### B. Opening PowerShell & Virtual Environment
Open a standard Windows PowerShell console and navigate to the project directory:

```powershell
cd c:\Enterprise-Trust-Platform
```

Activate the existing project virtual environment:

```powershell
.\venv\Scripts\Activate.ps1
```

> [!TIP]
> If PowerShell blocks the script with `Execution_Policies` restriction, bypass it for the current terminal session:
> ```powershell
> Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
> .\venv\Scripts\Activate.ps1
> ```
> Alternatively, execute Python directly using the virtual environment interpreter path:
> `.\venv\Scripts\python.exe <command>`

Verify dependencies using [requirements.txt](file:///c:/Enterprise-Trust-Platform/requirements.txt):

```powershell
.\venv\Scripts\pip list
```
All required libraries (`fastapi`, `uvicorn`, `pydantic`, `psycopg2-binary`, `redis`, `cryptography`, `requests`, `pytest`, `pydantic-settings`, `pillow`) are pre-installed in the virtual environment.

---

### C. Database Connectivity Verification (Read-Only)
The application connects to PostgreSQL using the configuration in [system_b_fintech/app/config.py](file:///c:/Enterprise-Trust-Platform/system_b_fintech/app/config.py):
- **Database Name:** `etp_db`
- **Host / Port:** `localhost:5433`
- **Application User:** `etp_app_user` (restricted least-privilege user)

Verify connectivity without exposing secrets or credentials in terminal output:

```powershell
.\venv\Scripts\python -c "import psycopg2, sys; sys.path.insert(0, 'system_b_fintech'); from app.config import get_db_url; conn = psycopg2.connect(get_db_url()); print('PostgreSQL Connection: SUCCESS (Connected to etp_db on port 5433)'); conn.close()"
```

---

### D. Critical Data Safety Warnings

> [!CAUTION]
> **DO NOT CASUALLY RUN SCHEMA RESETS OR TRUNCATE COMMANDS**  
> The live development database contains historical financial ledger balances (`ACC1023`: $1,300.00; `ACC2045`: $9,100.00) and 12 cryptographically anchored audit transactions from earlier project phases.  
> - **DO NOT** execute `DROP TABLE`, `TRUNCATE`, or `DELETE FROM bank_accounts`.
> - **DO NOT** re-run SQL initialization files (`01_init_roles_schemas.sql` or `02_full_fintech_schema.sql`) against an existing database.
> - **DO NOT** paste passwords, private keys (`.pem`), session tokens, or API secrets into terminal logs, Git commits, or public chat.
> - Use only the **read-only** SQL inspection queries provided in this guide unless executing an approved transfer test.

---

## 2. Launching the FinTech Desktop Application

### Exact PowerShell Launch Command
From the repository root (`c:\Enterprise-Trust-Platform`), execute the real application entry point in [system_b_fintech/app/main.py](file:///c:/Enterprise-Trust-Platform/system_b_fintech/app/main.py):

```powershell
.\venv\Scripts\python system_b_fintech\app\main.py
```

### Expected Startup Behavior
1. A modern, dark-themed **1180x760 desktop window** will open titled:  
   `Enterprise Trust Platform — TrustBank FinTech Terminal`.
2. Because no active session exists, the application starts in the **Unauthenticated State** and renders the centered `LoginView` card.
3. The login card displays:
   - Brand Header: `🏦 TrustBank FinTech Terminal`
   - Subtitle: `Enterprise Trust Platform — Phase 15 Multi-Role Workspace`
   - Development Persona Selector dropdown
   - Username and Password fields
   - Show Password toggle
   - Client IP indicator (`127.0.0.1`)
   - `Sign In to Terminal` button with glowing blue accent (`#89B4FA`)

### Stopping the Application
- Click the standard window **X** button, or press `Ctrl + C` in the PowerShell terminal.

---

## 3. Demo Persona Login & Role-Based Navigation Testing

### A. Synthetic Demo Personas & Credential Configuration
In adherence to security hardening requirements, synthetic demo credentials are **role-tiered** and configurable via local environment variables. Plaintext credentials are never hardcoded as application secrets.

| Persona Username | Assigned Role | Primary Workspace | Environment Override Variable | Default Tier Identifier |
| :--- | :--- | :--- | :--- | :--- |
| **`alice`** | Customer | Retail Banking Dashboard | `ETP_DEMO_CUSTOMER_PASSWORD` | Customer Tier |
| **`bob`** | Customer | Retail Banking Dashboard | `ETP_DEMO_CUSTOMER_PASSWORD` | Customer Tier |
| **`charlie`** | Customer | Pending KYC Workspace | `ETP_DEMO_CUSTOMER_PASSWORD` | Customer Tier |
| **`david_flagged`** | Customer | High-Balance AML Scenario | `ETP_DEMO_CUSTOMER_PASSWORD` | Customer Tier |
| **`ops_sarah`** | Operations | KYC Verification & Support Queue | `ETP_DEMO_OPS_PASSWORD` | Operations Tier |
| **`analyst`** | Compliance | AML Alert Surveillance & Triage | `ETP_DEMO_COMPLIANCE_PASSWORD` | Compliance Tier |
| **`admin`** | Administrator | Platform Governance & Audit Matrix | `ETP_DEMO_ADMIN_PASSWORD` | Administrator Tier |

#### How to Inspect or Override Credentials Locally:
To customize any demo password in PowerShell without modifying code:
```powershell
$env:ETP_DEMO_ADMIN_PASSWORD = "<your-custom-admin-password>"
$env:ETP_DEMO_CUSTOMER_PASSWORD = "<your-custom-customer-password>"
```
If environment variables are not explicitly defined, the seed engine uses development fallback defaults defined in [scripts/seed_fintech_data.py](file:///c:/Enterprise-Trust-Platform/scripts/seed_fintech_data.py#L33-L44).

---

### B. Testing the Login Flow Step-by-Step

#### Test 1: Convenient One-Click Development Persona Login
1. On the login screen, click the **DEVELOPMENT PERSONA SELECTOR** dropdown.
2. Select any persona (e.g., `alice (Customer - Alice Vance)`).
3. The username and its matching role-tier password will automatically pre-fill into the entry boxes.
4. Click **Sign In to Terminal**.
5. **Expected Result:** The login card closes, the authenticated desktop shell appears with a top header and left sidebar, and the `Overview & Financial Dashboard` is displayed.

#### Test 2: Invalid Credential Rejection
1. Sign out (click `⏻ Sign Out` in the top right header).
2. Enter username `alice` and type an incorrect password (e.g., `WrongPassword123!`).
3. Click **Sign In to Terminal**.
4. **Expected Result:** Login is blocked, a red warning banner appears (`⚠️ Invalid username or password.`), and no session is created in the database.

#### Test 3: Credential Separation Verification (Cross-Tier Rejection)
1. Select username `admin`.
2. Attempt to log in using the customer password.
3. Click **Sign In to Terminal**.
4. **Expected Result:** Login is blocked. Administrative accounts cannot authenticate with customer credentials.

---

### C. Role-Based Navigation & Access Boundary Verification

Log in as each persona in turn to verify role-specific navigation menus:

#### 1. Customer Persona (`alice` or `bob`)
- **Top Header:** Green role badge `👤 CUSTOMER`, username `alice`, status `● ACTIVE`.
- **Sidebar Menu (14 Modules):**
  - Dashboard Overview, Internal Transfers, Accounts & Balances, Cards Management, Digital Wallet, Beneficiaries, Loans & Credit, Investments & Wealth, Utility Bill Pay, Transaction History, Budgets & Analytics, Notifications, Help Desk & Support, Profile & KYC.
- **Administrative Protection:** Notice that `admin_portal`, `compliance_portal`, and `operations_portal` are **completely hidden** from the customer's navigation sidebar.

#### 2. Operations Specialist (`ops_sarah`)
- **Top Header:** Amber role badge `⚙️ OPERATIONS`, username `ops_sarah`.
- **Sidebar Menu (4 Modules):**
  - Operations Overview
  - KYC & Support Queue
  - Customer Account Search
  - Operational Reports

#### 3. Compliance Analyst (`analyst`)
- **Top Header:** Red role badge `⚖️ COMPLIANCE`, username `analyst`.
- **Sidebar Menu (4 Modules):**
  - Compliance Overview
  - AML Surveillance Alerts
  - Transaction Audit Ledger
  - Compliance Audit Reports

#### 4. System Administrator (`admin`)
- **Top Header:** Purple role badge `🛡️ ADMINISTRATOR`, username `admin`.
- **Sidebar Menu (4 Modules):**
  - Admin Dashboard
  - User & Role Matrix
  - System Audit Logs
  - Platform Configuration

---

### D. Testing Unauthorized View Access Barriers
In modern application security, **hiding a menu item alone is not sufficient authorization enforcement**. The shell implements controller-level boundary enforcement via `app.is_authorized_for_view()`.

To manually verify that boundary enforcement prevents unauthorized access:
1. Log in as Customer `alice`.
2. In the PowerShell terminal (or via interactive test), triggering navigation to `admin_portal` causes the shell to intercept the call.
3. **Expected Result:** A prominent red barrier card is rendered:  
   `🛑 ACCESS DENIED: ROLE BOUNDARY ENFORCED`  
   `User 'alice' with role 'Customer' does not possess required privileges for view 'admin_portal'.`  
   A return button `← Return to Authorized Dashboard` safely navigates the user back to their dashboard.

---

### E. Testing Sign Out & Session Invalidation
1. While logged in as any persona, click the **`⏻ Sign Out`** button in the top right corner.
2. **Expected Result:**
   - The desktop shell, navigation sidebar, and active views are cleanly destroyed.
   - The application immediately returns to the `LoginView` screen.
   - In PostgreSQL, the session row is transitioned from `ACTIVE` to `LOGGED_OUT` with a recorded `logout_time`.

To verify the database session status via PowerShell (read-only):
```powershell
.\venv\Scripts\python -c "import psycopg2, sys; sys.path.insert(0, 'system_b_fintech'); from app.config import get_db_url; conn = psycopg2.connect(get_db_url()); cur = conn.cursor(); cur.execute('SELECT session_id, status, login_time, logout_time FROM sessions ORDER BY login_time DESC LIMIT 1;'); row = cur.fetchone(); print(f'Session: {row[0][:18]}... | Status: {row[1]} | Logout Time: {row[3]}'); conn.close()"
```
*Expected Output:* Status shows `LOGGED_OUT` and `Logout Time` contains a valid UTC timestamp.

---

## 4. Manual UI Walkthrough Checklist & Module Status Matrix

When evaluating each screen in the desktop application, refer to the following status matrix:

| Module / View | Navigation Key | Implementation Status | Data Source / Backing Table | What to Verify in UI |
| :--- | :--- | :---: | :--- | :--- |
| **Login Portal** | `login` | **IMPLEMENTED** | `users`, `roles`, `sessions` | Persona selector, credential fields, show/hide toggle, inline error messages. |
| **Customer Dashboard** | `dashboard` | **IMPLEMENTED** | `bank_accounts`, `wallets`, `user_profiles` | Personal greeting (`Welcome back, Alice Vance!`), live balances (`ACC1023`: $1,300.00; `ACC1024`: $25,000.00; Wallet: $450.00). |
| **Internal Transfers** | `transfers` | **IMPLEMENTED** | `bank_accounts`, `transactions`, `audit_logs` | Auto-populated debit account with live balance, credit account selector, transfer execution. |
| **Operations Queue & Search** | `operations_portal`, `cust_search`, `reports_ops` | **IMPLEMENTED** | `kyc_records`, `support_tickets`, `users` | KYC queue review (Approve/Reject), support ticket triage, customer directory search, customer account dossier modal. |
| **AML Surveillance & Ledger** | `compliance_portal`, `compliance_ledger`, `reports_audit` | **IMPLEMENTED** | `fraud_alerts`, `transactions`, `users` | AML surveillance alert triage, synthetic screening trigger, enterprise transaction audit ledger, compliance summary report modal. |
| **Admin Console & Config** | `admin_portal`, `admin_audit`, `sys_config` | **IMPLEMENTED** | `users`, `roles`, `audit_logs`, `sessions` | Persona management (Suspend/Reactivate), searchable immutable audit logs with table filtering, safe configuration inspector dossier. |
| **Profile & KYC** | `profile` | **IMPLEMENTED** | `user_profiles`, `kyc_records` | Personal details display, KYC verification status, contact information updates with atomic audit logging. |
| **Multi-Account** | `accounts` | **IMPLEMENTED** | `bank_accounts` | Account portfolio listing, open new account (SAVINGS/CURRENT), freeze/unfreeze account status. |
| **Cards Management** | `cards` | **IMPLEMENTED** | `cards` (`card_last4`, `card_network`) | PCI-DSS masked PAN display, card activation, freeze/unfreeze toggle, daily spending limit adjustments. |
| **Digital Wallet** | `wallets` | **IMPLEMENTED** | `wallets` | Live wallet balance, bank account top-up, wallet-to-wallet P2P transfer, cash-out to linked bank account. |
| **Beneficiaries** | `beneficiaries` | **IMPLEMENTED** | `beneficiaries` | Trusted payee whitelist, add new beneficiary with IFSC validation, delete beneficiary, one-click transfer routing. |
| **Loans & Credit** | `loans` | **IMPLEMENTED** | `loans` | Active loan portfolio overview, loan application submission, EMI repayment deduction with atomic audit logging. |
| **Investments & SIP** | `investments` | **IMPLEMENTED** | `investments`, `sip_records` | Portfolio valuation, mutual fund unit purchase, unit redemption with live NAV calculation, recurring SIP schedule management. |
| **Utility Bill Pay** | `bills` | **IMPLEMENTED** | `bill_payments`, `bank_accounts` | Pending utility bill overview, electricity/water/internet bill payment with transaction receipts. |
| **Transaction History**| `history` | **IMPLEMENTED** | `transactions`, `transaction_details` | Comprehensive historical ledger, date/type filtering, detail receipts, formula-injection-safe CSV export. |
| **Budgets & Analytics**| `budgets` | **IMPLEMENTED** | `budgets`, `transactions` | Monthly budget limits by category, spend vs budget progress bars, category breakdown. |
| **Help Desk & Support**| `support` | **IMPLEMENTED** | `support_tickets` | Customer support ticket creation, category selection, live ticket resolution status tracking. |
| **Notifications** | `notifications` | **IMPLEMENTED** | `notifications` | In-app notification center, unread counter, mark as read, dismissal actions. |

> [!IMPORTANT]
> **Safety Rule for Internal Transfers:**  
> When viewing the `Internal Transfers` screen, inspect the dropdowns and live balances first. If you choose to execute a real transfer test, transfer a small amount (e.g. `$10.00`) between Alice's `ACC1024` and Bob's `ACC2045`. This will create a real database transaction and an audit log in `audit_logs`.

---

## 5. Automated Test Commands & Verification

All automated tests use standard `pytest` via the Windows virtual environment.

### A. Recommended: Run Single Comprehensive Verification Command
Execute the automated test runner which verifies database connectivity, applies development environment guards, and executes all Phase 15 tests:
```powershell
.\venv\Scripts\python scripts/run_phase15_verification.py
```
*Expected Result:*
```text
================================================================================
  Enterprise Trust Platform (ETP) - Phase 15 Automated Verification
================================================================================
[STEP 1/3] Verifying PostgreSQL Connectivity (Port 5433)...
  [+] Connected: Database='etp_db', User='etp_app_user', Port=5432

[STEP 2/3] Executing All Phase 15 Automated Test Suites (282 tests)...
============================= 282 passed in ~110s =============================
================================================================================
  Verification Execution Completed in 114.14s (Exit Code: 0)
================================================================================
[STEP 3/3] Phase 15 Scope Coverage Summary:
  [PASS] Subphase 15.1: SECP256k1 Cryptographic Signer & Canonicalization
  [PASS] Subphase 15.2: Database Migration, Performance Indexes & Audit Least Privilege
  [PASS] Subphase 15.3: PBKDF2 Password Hashing & Session Lifecycle Controller
  [PASS] Subphase 15.4: Repeatable Synthetic Seed Engine & RBAC Separation
  [PASS] Subphase 15.5: Professional FinTech Desktop Shell & Navigation Framework
  [PASS] Phase 15-A: Session Expiry Enforcement, Sweep & Config Documentation Baseline
  [PASS] Phase 15-B: Customer Financial Services & Core Account Workflows (Profile, KYC, Accounts, Cards, Wallets, Beneficiaries)
  [PASS] Phase 15-C: Advanced Retail & Wealth Workflows (Loans, Investments & SIP, Bills, History, Budgets, Support, Notifications)
  [PASS] Phase 15-D: Operations, Compliance & Administration Workflows (KYC/Support Queue, AML Screening & Triage, Suspension Lifecycle, Safe Config)
  [PASS] Phase 15-E: Audit Reliability, Monitoring Hardening & Trust-Core Verification (Sync DB + Outbox, Deduplication, Clean Trust Core, Offline/Live Fabric)
  [PASS] Phase 15-F: Full Shell Integration, Secondary View Routing & Final Verification Gate
  [PASS] Operations KYC & Support Queue Regression (k.created_at fixed)
```

Alternatively, run pytest directly with offline bypass:
```powershell
$env:ETP_FABRIC_OFFLINE="1"; .\venv\Scripts\pytest tests -v
```

---

### B. Run Subsystem Test Suites Individually

#### 1. Operations KYC & Support Queue Regression Tests (Phase 15 Bugfix)
Validates `kyc_records.created_at` schema column, join correctness, nullable timestamp handling, empty results, support tickets, and `OperationsView` UI data loading:
```powershell
.\venv\Scripts\pytest tests/integration/test_operations_workflow.py -v
```
*(6 passed in ~4s)*

#### 2. Desktop Shell & Navigation Framework Tests (Subphase 15.5)
Validates theme tokens, unauthenticated startup, role-based menus, authorization boundaries, and session lifecycles:
```powershell
.\venv\Scripts\pytest tests/unit/test_desktop_shell.py -v
```
*(5 passed in ~4s)*

#### 3. Database Migration Schema Tests (Subphase 15.2 & KYC Patch)
Validates non-destructive migration DDL, idempotency keywords, and table/column existence:
```powershell
.\venv\Scripts\pytest tests/unit/test_migration_schema.py -v
```
*(6 passed in ~1s)*

#### 4. Seed Idempotency & Role Authentication Tests (Subphase 15.4)
Validates production fail-fast guard, synthetic seed population, zero duplicate creation on reruns, and clean test-session cleanup:
```powershell
.\venv\Scripts\pytest tests/integration/test_seed_idempotency.py -v
```
*(4 passed in ~20s)*

#### 5. Database Least-Privilege Privilege Tests (Subphase 15.2)
Verifies that `etp_app_user` can `SELECT` and `INSERT` on `audit_logs`, but is strictly blocked from `UPDATE`, `DELETE`, and `TRUNCATE`:
```powershell
.\venv\Scripts\pytest tests/integration/test_db_privileges.py -v
```
*(7 passed in ~2s)*

#### 6. PBKDF2 Password Security & Auth Controller Tests (Subphase 15.3)
Validates 600,000 iteration PBKDF2 hashing, unique 16-byte random salts, constant-time verification, session timeouts, and ownership enforcement:
```powershell
.\venv\Scripts\pytest tests/unit/test_password_security.py tests/unit/test_auth_controller.py tests/integration/test_auth_session.py -v
```
*(18 passed in ~10s)*

#### 7. Cryptographic Engine & Deterministic Canonicalizer Tests (Phases 6–7 & Subphase 15.1)
Validates RFC 8785 deterministic JSON canonicalization, SECP256k1 ECDSA signature generation/verification, and SDK interceptor contracts:
```powershell
.\venv\Scripts\pytest tests/unit/test_canonicalizer.py tests/unit/test_crypto.py tests/unit/test_sdk_interceptor.py -v
```
*(8 passed in ~1s)*

---

### C. How to Read Test Results & Rerun a Failing Test
At the end of each test run, `pytest` prints a summary:
```text
============================= 46 passed in 35.61s =============================
```
If an individual test requires re-execution:
```powershell
.\venv\Scripts\pytest tests/unit/test_desktop_shell.py::test_shell_authorization_boundaries -v
```

---

## 6. Safe Read-Only Database Inspection Queries

Use these read-only SQL queries to inspect the live PostgreSQL state without modifying records or compromising secrets.

### A. Inspect Public Tables and Record Counts
Execute via PowerShell:
```powershell
.\venv\Scripts\python -c "import psycopg2, sys; sys.path.insert(0, 'system_b_fintech'); from app.config import get_db_url; conn = psycopg2.connect(get_db_url()); cur = conn.cursor(); cur.execute('''SELECT 'roles', count(*) FROM roles UNION ALL SELECT 'users', count(*) FROM users UNION ALL SELECT 'user_profiles', count(*) FROM user_profiles UNION ALL SELECT 'kyc_records', count(*) FROM kyc_records UNION ALL SELECT 'bank_accounts', count(*) FROM bank_accounts UNION ALL SELECT 'wallets', count(*) FROM wallets UNION ALL SELECT 'beneficiaries', count(*) FROM beneficiaries UNION ALL SELECT 'transactions', count(*) FROM transactions UNION ALL SELECT 'cards', count(*) FROM cards UNION ALL SELECT 'loans', count(*) FROM loans UNION ALL SELECT 'investments', count(*) FROM investments UNION ALL SELECT 'sip_records', count(*) FROM sip_records UNION ALL SELECT 'bill_payments', count(*) FROM bill_payments UNION ALL SELECT 'notifications', count(*) FROM notifications UNION ALL SELECT 'budgets', count(*) FROM budgets UNION ALL SELECT 'support_tickets', count(*) FROM support_tickets UNION ALL SELECT 'fraud_alerts', count(*) FROM fraud_alerts UNION ALL SELECT 'audit_logs', count(*) FROM audit_logs UNION ALL SELECT 'sessions', count(*) FROM sessions;'''); [print(f'{r[0]:<20} | {r[1]} rows') for r in cur.fetchall()]; conn.close()"
```

---

### B. Inspect User Personas and Assigned Roles (No Hashes Exposed)
```powershell
.\venv\Scripts\python -c "import psycopg2, sys; sys.path.insert(0, 'system_b_fintech'); from app.config import get_db_url; conn = psycopg2.connect(get_db_url()); cur = conn.cursor(); cur.execute('''SELECT u.username, r.role_name, u.status, u.created_at FROM users u LEFT JOIN roles r ON u.role_id = r.role_id ORDER BY u.created_at ASC;'''); [print(f'User: {r[0]:<15} | Role: {r[1]:<15} | Status: {r[2]}') for r in cur.fetchall()]; conn.close()"
```

---

### C. Inspect Account Identifiers and Ledger Balances
```powershell
.\venv\Scripts\python -c "import psycopg2, sys; sys.path.insert(0, 'system_b_fintech'); from app.config import get_db_url; conn = psycopg2.connect(get_db_url()); cur = conn.cursor(); cur.execute('''SELECT a.account_id, u.username, a.account_type, a.balance, a.status FROM bank_accounts a JOIN users u ON a.user_id = u.user_id ORDER BY a.account_id ASC;'''); [print(f'Account: {r[0]} | Owner: {r[1]:<15} | Type: {r[2]:<10} | Balance: ${float(r[3]):,.2f}') for r in cur.fetchall()]; conn.close()"
```
*Expected Output:*
- `ACC1023` (Alice): `$1,300.00` (SAVINGS)
- `ACC1024` (Alice): `$25,000.00` (CURRENT)
- `ACC2045` (Bob): `$9,100.00` (SAVINGS)
- `ACC3001` (Charlie): `$250.00` (SAVINGS)
- `ACC4001` (David): `$75,000.00` (CURRENT)

---

### D. Verify Audit-Log Least-Privilege Restrictions on `etp_app_user`
```powershell
.\venv\Scripts\python -c "import psycopg2, sys; sys.path.insert(0, 'system_b_fintech'); from app.config import get_db_url; conn = psycopg2.connect(get_db_url()); cur = conn.cursor(); cur.execute('''SELECT has_table_privilege('etp_app_user', 'audit_logs', 'SELECT') AS can_select, has_table_privilege('etp_app_user', 'audit_logs', 'INSERT') AS can_insert, has_table_privilege('etp_app_user', 'audit_logs', 'UPDATE') AS can_update, has_table_privilege('etp_app_user', 'audit_logs', 'DELETE') AS can_delete, has_table_privilege('etp_app_user', 'audit_logs', 'TRUNCATE') AS can_truncate;'''); res = cur.fetchone(); print(f'etp_app_user on audit_logs -> SELECT: {res[0]} | INSERT: {res[1]} | UPDATE: {res[2]} (Blocked) | DELETE: {res[3]} (Blocked) | TRUNCATE: {res[4]} (Blocked)'); conn.close()"
```
*Expected Output:* `SELECT: True | INSERT: True | UPDATE: False | DELETE: False | TRUNCATE: False`

---

## 7. Troubleshooting Guide

| Issue | Root Cause | Solution |
| :--- | :--- | :--- |
| **`Execution_Policies` error on venv activation** | Windows PowerShell security policy blocks local scripts. | Run: `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`, then re-run `.\venv\Scripts\Activate.ps1`. |
| **`psycopg2.OperationalError: could not connect to server`** | Docker container `etp_postgres` is stopped or port 5433 is blocked. | Verify Docker Desktop is running. Check container status with `docker compose ps`. Restart if needed: `docker compose up -d postgres`. |
| **`ModuleNotFoundError: No module named 'app'`** | Python invoked from a subfolder without setting `PYTHONPATH`. | Always run commands from the repository root: `c:\Enterprise-Trust-Platform`. |
| **`PermissionError` when accessing another user's records** | Controller-level ownership boundary is functioning as designed. | Customer personas can only access their own resources. Log in as `admin` if administrative review is required. |
| **`RuntimeError: CRITICAL SAFETY VIOLATION` during seeding** | Environment guard triggered by `APP_ENV=production`. | The seed script strictly refuses to run against production environments. Ensure `APP_ENV` is set to `development`. |
| **Display / Tkinter error in headless environment** | Tkinter requires an active Windows GUI window session. | Run the application from an interactive Windows desktop user session, not an SSH service token. |

---

## 8. Summary & Approved Subphase Gate

All instructions in this manual reflect the **actual verified codebase** as of Subphase 15.5.
- Subphases 15.1 – 15.5 are fully implemented, verified, and test-covered.
- In adherence to the project approval gate, **Subphase 15.6 (Customer Profile & KYC Management)** has not been started.
