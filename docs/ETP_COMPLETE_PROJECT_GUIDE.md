# Enterprise Trust Platform (ETP): Complete Project Understanding, Execution & Demonstration Guide

> **Project Title:** A Plug-and-Play Tamper-Evident Security Middleware for Enterprise Applications  
> **Target Audience:** Project Owner, Academic Mentors, Technical Evaluators, and Engineering Students  
> **Repository Root:** `C:\Enterprise-Trust-Platform`  
> **Current Version:** Phase 16 Completed (Accepted with Tracked Limitations)  
> **Operating Environment:** Windows 10/11, Python 3.12, Docker (PostgreSQL 17, Redis 7), Optional WSL2 (Hyperledger Fabric)  

---

## Table of Contents

1. [Chapter A — Project Overview & Core Philosophy](#chapter-a--project-overview--core-philosophy)
2. [Chapter B — Complete Architecture & Dual-System Model](#chapter-b--complete-architecture--dual-system-model)
3. [Chapter C — Technology Stack Deep-Dive](#chapter-c--technology-stack-deep-dive)
4. [Chapter D — Chronological Phase-by-Phase Development History (Phases 0–16)](#chapter-d--chronological-phase-by-phase-development-history-phases-016)
5. [Chapter E — Relational Database & Financial Workflows](#chapter-e--relational-database--financial-workflows)
6. [Chapter F — Enterprise Security Fundamentals & Cryptography](#chapter-f--enterprise-security-fundamentals--cryptography)
7. [Chapter G — Phase 16 Security Verification & Attack Simulations](#chapter-g--phase-16-security-verification--attack-simulations)
8. [Chapter H — Exact Windows Setup & PowerShell Runbook](#chapter-h--exact-windows-setup--powershell-runbook)
9. [Chapter I — Safe Testing & Verification Matrix](#chapter-i--safe-testing--verification-matrix)
10. [Chapter J — Comprehensive Troubleshooting Guide](#chapter-j--comprehensive-troubleshooting-guide)
11. [Chapter K — Demonstration Script & Mentor Viva Defense](#chapter-k--demonstration-script--mentor-viva-defense)
12. [Chapter L — Security Glossary & Sequential Learning Roadmap](#chapter-l--security-glossary--sequential-learning-roadmap)

---

# Chapter A — Project Overview & Core Philosophy

### 1. What ETP Is and What Problem It Solves
The **Enterprise Trust Platform (ETP)** is an anti-tamper security middleware and cryptographic proof platform designed to protect relational enterprise databases (such as core banking ledgers) against **unauthorized out-of-band modifications**, **privileged insider threats**, and **silent database tampering**.

In a traditional software system, the relational database (PostgreSQL, Oracle, MySQL) is the ultimate source of truth. If a database record says an account holds \$1,000,000.00, the application trusts that value implicitly.

### 2. The Inherent Vulnerability of Traditional Databases
Why is trusting a standard database dangerous in enterprise and banking environments?
1. **The Privileged Insider Threat:** A Database Administrator (DBA), cloud infrastructure engineer, or attacker possessing stolen administrative credentials (`psql -U postgres`) can bypass application security controls completely and execute direct SQL commands:
   ```sql
   UPDATE bank_accounts SET balance = 1000000.00 WHERE account_id = 'ACC1023';
   ```
2. **Audit Log Erasure:** If audit logs are stored inside the same database, the privileged attacker can simultaneously modify or delete the audit trails:
   ```sql
   DELETE FROM audit_logs WHERE target_record_id = 'ACC1023';
   ```
3. **Database Triggers Are Ineffective Against Superusers:** While PostgreSQL triggers can log modifications, any database superuser can execute:
   ```sql
   ALTER TABLE bank_accounts DISABLE TRIGGER ALL;
   UPDATE bank_accounts SET balance = balance + 500000.00;
   ALTER TABLE bank_accounts ENABLE TRIGGER ALL;
   ```
4. **Silent Corruption:** Normal banking software never knows the balance was altered. The next day, the attacker transfers legitimate cash out of the institution.

### 3. "Tamper-Evident" vs. "Tamper-Proof"
A crucial architectural concept in computer security is understanding the distinction between these two terms:
- **Tamper-Proof (Impossible in Software):** Implies that data can *never* be physically modified on disk. In real-world computing, if an adversary has physical access, root operating system privileges, or hardware disk access, they can always overwrite bits on a magnetic drive or SSD. Software alone cannot physically prevent a superuser from issuing raw disk writes.
- **Tamper-Evident (Guaranteed by ETP):** A mathematical guarantee that *any* unauthorized alteration, no matter how small, is immediately and incontrovertibly **detectable**. Even if an attacker successfully changes a database value, the cryptographic hash of that record will no longer match the digitally signed, independently anchored proof. The platform raises an immediate security alarm.

### 4. What ETP Demonstrates vs. What It Cannot Guarantee
- **What ETP Demonstrates:**
  - Mathematically verifiable detection of direct SQL balance tampering within seconds.
  - Cryptographic digital signing (ECDSA SECP256k1) and deterministic canonicalization (RFC 8785) for financial state records.
  - Atomic database audit logging where financial updates and audit entries succeed or fail together.
  - Network-level replay protection and rejection of altered digests.
  - Key rotation lifecycles where historical proofs remain permanently verifiable.
  - Role-based access control (RBAC) across Customer, Operations, Compliance, and Administrator roles.
- **What ETP Does NOT Claim or Guarantee:**
  - It does NOT claim accredited regulatory certification (e.g., PCI-DSS, SOC-2, ISO 27001).
  - It does NOT provide live distributed consensus when running in local offline simulation mode (`ETP_FABRIC_OFFLINE=1`).
  - It is NOT a substitute for physical hardware security modules (HSM) in production data centers.

### 5. Elevator Pitches for Mentors and Reviewers
- **1-Minute Elevator Pitch:**
  > *"Traditional enterprise applications blindly trust their database administrators. If a rogue DBA alters a bank balance directly in PostgreSQL, the banking application has no way of knowing it was tampered with. The Enterprise Trust Platform (ETP) solves this by decoupling the business application from an independent cryptographic trust core. Every legitimate financial transaction is deterministically hashed, digitally signed with SECP256k1 elliptic curves, and anchored outside the database. An independent surveillance agent constantly scans the database; if anyone tampers with a balance out-of-band, ETP detects the discrepancy within seconds, generates forensic diffs, and alerts the Security Operations Center."*

- **5-Minute Deep-Dive Summary:**
  > *"ETP implements a zero-trust dual-system architecture. System B is a comprehensive FinTech banking terminal built in Python and Tkinter, supporting 16 financial modules across 4 operational roles. Every time funds are moved, System B uses atomic PostgreSQL transactions to write the financial update and audit record synchronously. Simultaneously, our zero-touch Python SDK canonicalizes the state according to RFC 8785 and generates an ECDSA SECP256k1 digital signature. This proof is sent to System A, a dedicated FastAPI security gateway backed by high-speed Redis caching and a Hyperledger Fabric distributed ledger.*  
  > *If an attacker logs directly into PostgreSQL and modifies an account balance using raw SQL, our autonomous background surveillance agent catches the mismatch because the raw database state diverges from the cryptographically signed audit log. In Phase 16, we proved this with comprehensive attack simulations: 298 tests passing across direct SQL inflation/deflation, network replay attacks, concurrent duplicate submission floods, and zero-downtime key rotation—all cryptographically attested by a signed verification certificate."*

---

# Chapter B — Complete Architecture & Dual-System Model

ETP separates concerns into two distinct architectural domains: **System B (Business Core)** and **System A (Trust Core)**.

```
+===================================================================================================+
|                                    ENTERPRISE TRUST PLATFORM                                      |
+===================================================================================================+
|                                                                                                   |
|  [ ACTORS: Customer / Operations / Compliance / Admin ]                                           |
|                           │                                                                       |
|                           ▼ (Interactive Desktop Terminal)                                        |
|  ┌─────────────────────────────────────────────────────────────────────────────────────────────┐  |
|  │ SYSTEM B: FINTECH BANKING APPLICATION (system_b_fintech/)                                   │  |
|  │ - UI Tier: Modern Catppuccin Dark Desktop Shell (main_window.py, theme.py)                  │  |
|  │ - 16 Business Modules: Accounts, Transfers, Wallets, Cards, Loans, Investments, KYC, etc.  │  |
|  │ - Controllers: AuthController, CustomerController, OperationsController, etc.               │  |
|  │ - Persistence: Atomic Transactions on PostgreSQL 17 (DB_PORT=5433, db_user=etp_app_user)   │  |
|  │ - Audit Engine: Synchronous DB persistence + Durable local outbox (audit_outbox.jsonl)      │  |
|  └──────────────────────────────────────────────┬──────────────────────────────────────────────┘  |
|                                                 │ (Zero-Touch Interception via ETP SDK)           |
|                                                 ▼                                                 |
|  ┌─────────────────────────────────────────────────────────────────────────────────────────────┐  |
|  │ ETP PYTHON SDK (sdk_python/etp_sdk/)                                                        │  |
|  │ - Canonicalizer: RFC 8785 Deterministic JSON formatting (strict key sorting, float fixing)  │  |
|  │ - Hasher: SHA-256 State Digest generation (64-character hexadecimal fingerprint)           │  |
|  │ - CryptoSigner: SECP256k1 Elliptic Curve Digital Signature Algorithm (ECDSA)               │  |
|  │ - Client: SystemAClient dispatches proof metadata to Security Gateway                       │  |
|  └──────────────────────────────────────────────┬──────────────────────────────────────────────┘  |
|                                                 │ (HTTP POST /api/v1/trust/proof)                 |
|                                                 ▼                                                 |
|  ┌─────────────────────────────────────────────────────────────────────────────────────────────┐  |
|  │ SYSTEM A: TRUST CORE GATEWAY (system_a_trust_core/)                                         │  |
|  │ - REST API: FastAPI Gateway on Port 8001 (system_a_trust_core/app/main.py)                  │  |
|  │ - Replay Protection: Atomic Redis proof locking (SET proof_lock:{tx_id} NX EX 60)           │  |
|  │ - Revocation Registry: Redis Set (etp:revoked_keys) blocking compromised public keys        │  |
|  │ - Proof Cache: Redis 7 In-Memory Cache (sub-millisecond queries, 1-hour TTL)                │  |
|  │ - Ledger Layer: Hyperledger Fabric Chaincode (PutTrustProof / GetTrustProof in Go)          │  |
|  │   * Offline Mode: ETP_FABRIC_OFFLINE=1 (Graceful local fallback, fabric_committed: False)   │  |
|  └──────────────────────────────────────────────┬──────────────────────────────────────────────┘  |
|                                                 ▲                                                 |
|                                                 │ (HTTP POST /api/v1/incidents)                   |
|  ┌──────────────────────────────────────────────┴──────────────┐   ┌───────────────────────────┐  |
|  │ AUTONOMOUS SURVEILLANCE AGENT (scripts/run_db_monitor.py)   │   │ SYSTEM A SOC DASHBOARD    │  |
|  │ - Continuously polls PostgreSQL raw balances every 5s       │──▶│ - Tkinter SOC GUI         │  |
|  │ - Compares DB balance against authoritative audit_logs      │   │ - Live alert list (Tree)  │  |
|  │ - Detects out-of-band direct SQL tampering                  │   │ - Side-by-side JSON diffs │  |
|  │ - Deduplicates ongoing alerts via stable SHA-256 fingerprints│   │ - Connects to Port 8001   │  |
|  └─────────────────────────────────────────────────────────────┘   └───────────────────────────┘  |
+===================================================================================================+
```

### 1. System B: FinTech Application (Business Core)
- **Path:** `c:\Enterprise-Trust-Platform\system_b_fintech\`
- **Role:** The user-facing banking software. It provides an authentic enterprise financial interface with 16 functional modules (checking/savings accounts, deposits, withdrawals, peer-to-peer transfers, digital wallets, credit/debit card controls, loan applications/repayments, mutual funds/SIP investments, utility bill payments, budgeting analytics, KYC document submission, customer support ticketing, fraud triage, user suspension, and audit inspection).
- **Database Boundary:** Connects to PostgreSQL (`etp_db`) as `etp_app_user`. It has permissions to read and write operational tables, but its permissions on `audit_logs` are strictly restricted to `SELECT` and `INSERT` (`UPDATE`, `DELETE`, and `TRUNCATE` are revoked).

### 2. ETP Python SDK: Integration Middleware
- **Path:** `c:\Enterprise-Trust-Platform\sdk_python\etp_sdk\`
- **Role:** Sits between the application controllers and System A. It intercepts financial state changes, scrubs private customer PII, canonicalizes the data, computes a SHA-256 hash, and signs that hash with the application's SECP256k1 private key.

### 3. System A: Trust Core (Security Gateway & Ledger)
- **Path:** `c:\Enterprise-Trust-Platform\system_a_trust_core\`
- **Role:** Operates on an isolated network/port (Port 8001). It validates cryptographic signatures, enforces replay protection, manages public key revocation, and writes immutable proofs to Hyperledger Fabric and Redis.
- **API Endpoints (FastAPI):**
  - `POST /api/v1/trust/proof`: Ingests and validates a trust proof from System B.
  - `GET /api/v1/trust/proof/{transaction_id}`: Retrieves proof metadata (first checking Redis cache, falling back to ledger).
  - `POST /api/v1/trust/keys/revoke`: Adds a compromised public key to the revocation registry.
  - `GET /api/v1/trust/keys/status?public_key=...`: Checks whether a key is currently active or revoked.
  - `POST /api/v1/incidents`: Receives tampering reports from the monitoring daemon.
  - `GET /api/v1/incidents`: Returns all registered security incidents for SOC display.

### 4. Independent Database Monitoring Daemon
- **Path:** `c:\Enterprise-Trust-Platform\scripts\run_db_monitor.py`
- **Role:** An independent background process. It queries the raw `bank_accounts` table in PostgreSQL and cross-references each balance against the latest legitimate entry in `audit_logs`. If the database balance does not equal the expected audit balance, it flags an out-of-band SQL tampering incident and sends an alert to System A.

### 5. System A SOC Admin Dashboard
- **Path:** `c:\Enterprise-Trust-Platform\system_a_trust_core\app\ui\admin_dashboard.py`
- **Role:** A dedicated desktop GUI for security analysts. It polls System A's `/api/v1/incidents` endpoint every 3 seconds. When a tampering incident is reported, it displays a red warning in the alert tree and renders a side-by-side JSON comparison showing the expected trusted state versus the compromised raw database state.

---

# Chapter C — Technology Stack Deep-Dive

| Technology | What It Is | Why ETP Uses It | Repository Location | Failure / Fallback Behavior |
|:---|:---|:---|:---|:---|
| **Python 3.12** | High-level programming language | Rapid prototyping, strong cryptographic libraries (`cryptography`), and clean async API frameworks. | Entire repository | System cannot run. |
| **Tkinter** | Standard Python Desktop GUI library | Lightweight, zero-external-binary desktop interfaces for both the banking terminal and the SOC dashboard. | `system_b_fintech/app/ui/`<br>`system_a_trust_core/app/ui/` | Desktop UI unavailable; automated test suites still function via headless fixtures. |
| **FastAPI & Uvicorn** | High-performance Python async REST framework | Sub-millisecond JSON serialization, automatic OpenAPI documentation, and high-throughput security gateway. | `system_a_trust_core/app/main.py` | System A offline; System B spools proofs locally without crashing banking workflows. |
| **PostgreSQL 17** | Relational SQL Database (Docker port 5433) | ACID compliance, row-level locking, foreign-key constraints, and granular privilege controls (`REVOKE UPDATE`). | `infra/sql/`<br>`docker-compose.yml` | Application halts financial operations cleanly; audit logger spools to `audit_outbox.jsonl`. |
| **Redis 7** | In-Memory Key-Value Data Store (Docker port 6379) | Sub-millisecond proof caching, atomic replay reservation (`SET NX`), and revocation set storage. | `system_a_trust_core/app/services/redis_adapter.py` | Falls back to in-process memory cache and local thread-safe lock. |
| **SHA-256** | Cryptographic One-Way Hash Function | Generates a fixed 256-bit (64-hex-char) deterministic digital fingerprint of any financial payload. | `sdk_python/etp_sdk/hasher.py` | Cryptographic integrity verification impossible. |
| **SECP256k1 ECDSA** | Elliptic Curve Digital Signature Algorithm | Asymmetric digital signatures (same curve used by Bitcoin/Ethereum) for mathematical non-repudiation. | `sdk_python/etp_sdk/crypto_signer.py` | Transaction authenticity cannot be established. |
| **RFC 8785 JSON Canonicalization** | Strict JSON normalization standard | Ensures dictionary keys are deterministically sorted and whitespace is stripped before hashing. | `sdk_python/etp_sdk/canonicalizer.py` | Hash collisions and false verification failures due to varying key orders. |
| **Hyperledger Fabric 2.5** | Permissioned Enterprise Blockchain Ledger | Immutable, distributed append-only ledger for storing trust proofs across enterprise consortium peers. | `infra/fabric/chaincode/go/`<br>`system_a_trust_core/app/core/fabric_client.py` | Graceful fallback to offline simulation mode (`ETP_FABRIC_OFFLINE=1`). |

### Critical Technical Distinctions (What Students & Mentors Often Confuse)
1. **Hashing is NOT Encryption:**
   - *Hashing (One-Way):* `SHA-256(data) -> digest`. You cannot decrypt a hash back into plaintext. It is used strictly for integrity checking.
   - *Encryption (Two-Way):* `Encrypt(data, key) -> ciphertext; Decrypt(ciphertext, key) -> data`. Used for confidentiality.
2. **Digital Signatures Do NOT Prove Data is "True":**
   - A digital signature only proves that *the owner of the private key signed this specific payload* and that the payload was not altered in transit. It does not prove that the user actually has money in real life.
3. **Redis is NOT an Immutable Ledger:**
   - Redis is an in-memory cache. If Redis is restarted without disk persistence, volatile data is lost. It is used for performance, not permanent legal anchoring.
4. **Offline Simulation Mode is NOT Live Blockchain Consensus:**
   - When `ETP_FABRIC_OFFLINE=1`, System A cryptographically validates proofs and caches them in Redis, but does NOT broadcast them to live Hyperledger Fabric orderers and peers.
5. **A Passing Test Suite is NOT Regulatory Certification:**
   - Passing 298 internal tests proves software correctness according to specification. It does NOT constitute accredited PCI-DSS, SOC-2, or ISO certification.

---

# Chapter D — Chronological Phase-by-Phase Development History

The platform was built incrementally across 17 distinct development phases (Phases 0 through 16):

### Phase 0: Environment Bootstrapping
- **Objective:** Establish Python virtual environment, Docker container definitions, and core project configuration.
- **Repository Evidence:** `docker-compose.yml`, `requirements.txt`, `.env.example`.
- **Key Outcome:** Containerized PostgreSQL 17 on port 5433 and Redis 7 on port 6379.

### Phase 1: Repository Structure & Isolation
- **Objective:** Strictly isolate System A, System B, and the shared SDK into separate directory trees.
- **Repository Evidence:** `system_a_trust_core/`, `system_b_fintech/`, `sdk_python/`.
- **Key Outcome:** Clear architectural boundaries preventing business code from directly importing private blockchain signing keys.

### Phase 2: PostgreSQL Infrastructure & DDL Schemas
- **Objective:** Define authoritative relational schemas for core banking.
- **Repository Evidence:** `infra/sql/01_init_roles_schemas.sql`, `infra/sql/02_full_fintech_schema.sql`.
- **Key Outcome:** Tables created: `roles`, `users`, `bank_accounts`, `transactions`, `audit_logs`.

### Phase 3: System B FinTech Business MVP
- **Objective:** Build working desktop banking application with Tkinter interface.
- **Repository Evidence:** `system_b_fintech/app/main.py`, `system_b_fintech/app/controllers/account_controller.py`.
- **Key Outcome:** Working account creation, cash deposits, withdrawals, and account-to-account funds transfers.

### Phase 4: Application Audit Logging Framework
- **Objective:** Capture before-and-after JSON snapshots for all state-changing operations.
- **Repository Evidence:** `system_b_fintech/app/utils/audit_logger.py`.
- **Key Outcome:** Detailed logging of user IDs, session IDs, table names, record IDs, and timestamps.

### Phase 5: Python SDK / Middleware Interceptor
- **Objective:** Implement zero-touch database interception using decorator/wrapper patterns.
- **Repository Evidence:** `sdk_python/etp_sdk/interceptor.py`, `sdk_python/etp_sdk/client.py`.
- **Key Outcome:** Automatic dispatch of proof events without cluttering business logic controllers.

### Phase 6: Deterministic Canonicalization & Hashing
- **Objective:** Eliminate JSON serialization ambiguity so identical states always yield identical hashes.
- **Repository Evidence:** `sdk_python/etp_sdk/canonicalizer.py`, `sdk_python/etp_sdk/hasher.py`.
- **Key Outcome:** Compliance with RFC 8785 (lexicographical key sorting, float formatting, UTF-8 normalization).

### Phase 7: Asymmetric Cryptographic Signing Engine
- **Objective:** Implement SECP256k1 elliptic curve digital signatures.
- **Repository Evidence:** `sdk_python/etp_sdk/crypto_signer.py`.
- **Key Outcome:** Private key generation, PEM serialization, digital signing, and public key verification.

### Phase 8: Hyperledger Fabric Distributed Proof Layer
- **Objective:** Create smart contract chaincode to store immutable proof metadata.
- **Repository Evidence:** `infra/fabric/chaincode/go/trustproof.go`.
- **Key Outcome:** Go chaincode with `PutTrustProof` and `GetTrustProof` functions.

### Phase 9: System A FastAPI Security Gateway
- **Objective:** Expose high-performance REST endpoints for proof ingestion and verification.
- **Repository Evidence:** `system_a_trust_core/app/main.py`.
- **Key Outcome:** `/api/v1/trust/proof` and `/api/v1/incidents` endpoints.

### Phase 10: Redis Trusted-State Performance Cache
- **Objective:** Cache verified proofs in memory to avoid querying the ledger on every request.
- **Repository Evidence:** `system_a_trust_core/app/services/redis_adapter.py`.
- **Key Outcome:** Sub-millisecond proof verification lookups with 1-hour TTL.

### Phase 11: PostgreSQL Engine-Level Audit Triggers
- **Objective:** Ensure direct SQL queries are captured at the database engine level.
- **Repository Evidence:** `infra/sql/02_full_fintech_schema.sql` (trigger definitions).
- **Key Outcome:** Engine-level capture of `INSERT` and `UPDATE` operations into `audit_logs`.

### Phase 12: Independent Database Monitoring Agent
- **Objective:** Build an autonomous background scanner to reconcile DB state against audit proofs.
- **Repository Evidence:** `scripts/run_db_monitor.py`.
- **Key Outcome:** Continuous reconciliation loop detecting out-of-band SQL balance tampering.

### Phase 13: Security Alert Engine & Incident Tracking
- **Objective:** Manage and record detected tampering incidents in System A.
- **Repository Evidence:** `system_a_trust_core/app/services/alert_engine.py`.
- **Key Outcome:** Automatic assignment of UUID incident IDs, severity ratings, and forensic state diffs.

### Phase 14: System A SOC Admin Dashboard
- **Objective:** Provide a desktop visual interface for security operations personnel.
- **Repository Evidence:** `system_a_trust_core/app/ui/admin_dashboard.py`.
- **Key Outcome:** Real-time polling desktop UI rendering active tamper alerts and forensic evidence.

### Phase 15: Full FinTech Module Expansion (Phases 15-A through 15-F)
- **15-A (Key Management):** Persistent SECP256k1 keys in `infra/crypto/keys/`, `.gitignore` credential protections.
- **15-B (Schema Migration & Least Privilege):** `infra/sql/03_phase15_schema_enhancements.sql` adding `budgets`, `support_tickets`, `fraud_alerts`, 19 B-Tree indexes, and revoking `UPDATE/DELETE/TRUNCATE` on `audit_logs` for `etp_app_user`.
- **15-C (Password Security & Customer Modules):** PBKDF2-HMAC-SHA256 (600,000 iterations), session controller, wallet top-ups, P2P transfers, loan repayments, mutual fund investments, and bill settlements.
- **15-D (Multi-Role Operational Portals):** Dedicated controllers and views for Operations (KYC, tickets), Compliance (fraud alerts, AML screening), and Admin (user suspension, audit inspector).
- **15-E (Atomic Audit Persistence):** Re-architected `audit_logger.py` so business updates and audit logs commit atomically within the same caller-owned PostgreSQL connection, with local outbox file fallback (`audit_outbox.jsonl`).
- **15-F (Navigation Security & Test Hardening):** Strict default-deny access control on secondary desktop navigation keys and Tkinter test fixture bounded retries.

### Phase 16: Security Verification & Attack Simulations (Workstreams 16.1 through 16.4)
- **16.1 (Tamper Simulation & Invariance):** Red-team harness (`scripts/run_tamper_sim.py`) injecting balance inflation and deflation, verifying 100% pre-existing account balance invariance.
- **16.2 (Replay Protection & Forgery):** Atomic proof reservation (`claim_proof_slot` with `SET NX`), rejection of identical proof replays (409 Conflict) and corrupted signatures (401 Unauthorized).
- **16.3 (Key Rotation & Revocation):** Seamless transition from Key V1 to Key V2, permanent verification of historical proofs, and immediate rejection of revoked keys (403 Forbidden).
- **16.4 (Automated Harness & Certificate):** Master verification runner (`scripts/run_phase16_verification.py`) and cryptographically signed technical security certificate (`docs/ETP_SECURITY_VERIFICATION_CERTIFICATE.json`).

---

# Chapter E — Relational Database & Financial Workflows

### 1. Database Schema Breakdown (Actual Tables in PostgreSQL)

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                 CORE SCHEMA TABLES                                     │
├──────────────────────────┬─────────────────────────────────────────────────────────────┤
│ Table Name               │ Purpose & Key Columns                                       │
├──────────────────────────┼─────────────────────────────────────────────────────────────┤
│ roles                    │ role_id (R1..R4), role_name, permissions (JSONB)            │
│ users                    │ user_id (UUID), username, password_hash (PBKDF2), status    │
│ user_profiles            │ profile_id, user_id, full_name, email, phone_number         │
│ kyc_records              │ kyc_id, user_id, document_type, document_number, status     │
│ bank_accounts            │ account_id, user_id, account_type, balance (NUMERIC), status│
│ wallets                  │ wallet_id, user_id, balance (NUMERIC 15,4), status          │
│ beneficiaries            │ beneficiary_id, user_id, beneficiary_account_id, ifsc_code │
│ transactions             │ transaction_id, sender_account_id, amount, transaction_type │
│ transaction_details      │ detail_id, transaction_id, remarks, fee                     │
│ cards                    │ card_id, user_id, card_last4, card_network, expiry_date     │
│ loans                    │ loan_id, user_id, loan_amount, outstanding_balance, status  │
│ investments              │ investment_id, user_id, fund_name, units, nav, current_value│
│ sip_records              │ sip_id, investment_id, installment_amount, frequency        │
│ bill_payments            │ bill_id, user_id, biller_name, amount, due_date, status     │
│ budgets                  │ budget_id, user_id, category, monthly_limit, month_year     │
│ support_tickets          │ ticket_id, user_id, subject, category, message, status      │
│ fraud_alerts             │ alert_id, transaction_id, user_id, rule_name, risk_score   │
│ notifications            │ notification_id, user_id, message, is_read                  │
│ sessions                 │ session_id, user_id, ip_address, login_time, status         │
│ audit_logs               │ log_id (UUID), session_id, user_id, operation, target_table,│
│                          │ target_record_id, old_value (JSONB), new_value (JSONB)      │
└──────────────────────────┴─────────────────────────────────────────────────────────────┘
```

### 2. Explanation of ACID Transaction Atomicity
In financial systems, an operation must be **atomic**: either every step succeeds, or the entire operation is completely rolled back as if it never happened.

**Real Code Example: Internal Funds Transfer (`CustomerController.transfer_funds`)**
```python
# Location: system_b_fintech/app/controllers/customer_controller.py
conn = self.db.get_connection()
try:
    with conn.cursor() as cur:
        # Step 1: Deduct balance from sender (ROW LOCK via SELECT FOR UPDATE)
        cur.execute("SELECT balance FROM bank_accounts WHERE account_id = %s FOR UPDATE;", (src_acc,))
        cur.execute("UPDATE bank_accounts SET balance = balance - %s WHERE account_id = %s;", (amount, src_acc))
        
        # Step 2: Add balance to recipient
        cur.execute("UPDATE bank_accounts SET balance = balance + %s WHERE account_id = %s;", (amount, dest_acc))
        
        # Step 3: Insert transaction history record
        cur.execute("INSERT INTO transactions (...) VALUES (...);")
        
        # Step 4: Write audit log record on the SAME connection (Phase 15-E Atomic Audit)
        self.audit_logger.log_event(..., db_conn=conn)
        
    # Step 5: COMMIT EVERYTHING ATOMICALLY
    conn.commit()
except Exception as e:
    # If ANY step failed, ROLL BACK EVERYTHING (balance restored, audit record dropped)
    conn.rollback()
    raise e
```

---

# Chapter F — Enterprise Security Fundamentals & Cryptography

### 1. Authentication vs. Authorization
- **Authentication (AuthN):** "Who are you?" Verified in ETP by checking the username and PBKDF2 password hash in `AuthController.authenticate()`.
- **Authorization (AuthZ):** "What are you allowed to do?" Enforced in ETP by role checks (`Customer`, `Operations`, `Compliance`, `Admin`). If a customer attempts to access `/admin` or call `AdminController.suspend_customer()`, the request is rejected with `PermissionError`.

### 2. Password Security: PBKDF2-HMAC-SHA256
Passwords in ETP are never stored in plaintext. They are protected using **PBKDF2 (Password-Based Key Derivation Function 2)** with HMAC-SHA256:
- **Salt:** A cryptographically random 16-byte salt (`os.urandom(16)`) generated for every user.
- **Iterations:** 600,000 hashing rounds (exceeding OWASP minimum recommendations).
- **Format:** `pbkdf2:sha256:600000$<salt_hex>$<hash_hex>`.
- **Resistance:** Defends against precomputed rainbow table attacks and high-speed GPU brute-forcing.

### 3. Least-Privilege Database Access
In PostgreSQL, ETP configures two separate database roles:
- `etp_admin`: Database superuser used only for initial schema creation and administrative migrations.
- `etp_app_user`: Operational role used by System B. It has full permissions on business tables, but its permissions on `audit_logs` are strictly restricted:
  ```sql
  REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM etp_app_user;
  GRANT SELECT, INSERT ON audit_logs TO etp_app_user;
  ```
  Even if an attacker finds a SQL injection flaw in the web application, they cannot delete or alter existing audit records through `etp_app_user`.

### 4. Canonicalization (RFC 8785) & Deterministic Hashing
In standard JSON, dictionary keys can appear in any order:
`{"account_id": "ACC1", "balance": 500.0}` vs `{"balance": 500.0, "account_id": "ACC1"}`.
To a standard SHA-256 hasher, these two strings produce completely different hashes.

RFC 8785 solves this by enforcing:
1. Lexicographical UTF-16 code unit sorting of all object keys.
2. Stripping all insignificant whitespace between keys and values.
3. Strict representation of numbers and booleans.
4. Deterministic encoding into UTF-8 bytes.

### 5. Asymmetric Signatures (ECDSA SECP256k1)
ETP uses the same elliptic curve cryptography as modern distributed networks:
- **Private Key:** Maintained strictly within the secure application boundary (`system_b_private.pem`). Used to sign hashes.
- **Public Key:** Published to System A (`system_b_public.pem`). Used by anyone to verify signatures.
- **Verification Rule:** Given payload $M$, public key $K_{pub}$, and signature $S$:
  $$\text{Verify}(K_{pub}, \text{SHA256}(\text{Canonicalize}(M)), S) \in \{\text{True}, \text{False}\}$$

### 6. Replay Attack Prevention
A **replay attack** occurs when an eavesdropper intercepts a legitimate signed transaction and submits it again across the network to double-spend funds.

ETP prevents this in `System A` (`RedisAdapter.claim_proof_slot`):
```python
# Location: system_a_trust_core/app/services/redis_adapter.py
acquired = self.client.set(f"proof_lock:{transaction_id}", "1", nx=True, ex=60)
if not acquired:
    raise HTTPException(status_code=409, detail="Replay attack detected: Transaction already claimed.")
```
The Redis `SET ... NX` command is an **atomic operation**. If two identical requests arrive simultaneously, exactly one acquires the key, and the other is immediately rejected with HTTP 409 Conflict.

---

# Chapter G — Phase 16 Security Verification & Attack Simulations

Phase 16 executed real, observable red-team attack simulations against the platform without altering pre-existing financial data:

### Workstream 16.1: Database Tampering Simulation & Balance Invariance
- **Script:** `scripts/run_tamper_sim.py`
- **Tests:** `tests/security/test_tamper_simulation.py` (6 tests)
- **What It Does:** Provisions an isolated synthetic test account (`ACC-SIM-XXXX`), records an authoritative audit log entry, and then executes a direct SQL `UPDATE` inflating the balance from \$5,000 to \$1,000,000. It triggers `DatabaseMonitor.run_single_scan()`, confirms the discrepancy is caught with a stable 64-character SHA-256 fingerprint, deletes the test account, and proves that 100% of pre-existing accounts maintain identical balances.

### Workstream 16.2: Network Replay & Signature Forgery Simulations
- **Tests:** `tests/security/test_network_replay_attacks.py` (6 tests)
- **What It Does:** Submits valid proofs, then immediately replays the identical proof (rejected with 409 Conflict). Modifies a single character in the payload digest (rejected with 401 Unauthorized). Corrupts raw signature bytes (rejected with 401 Unauthorized). Executes a concurrent flood of 10 threads submitting the same transaction ID (exactly 1 succeeds, 9 rejected).

### Workstream 16.3: Key Rotation Lifecycle & Signing Stress
- **Tests:** `tests/security/test_key_rotation_stress.py` (4 tests)
- **What It Does:** Transitions signing keys from Key V1 to Key V2. Validates that historical proofs created under Key V1 remain cryptographically verifiable using Public Key V1, while new proofs sign under Key V2. Revokes Key V1 via `/api/v1/trust/keys/revoke` and verifies that new proofs claiming Key V1 are immediately rejected with 403 Forbidden. Concurrently signs 25 proofs across threads with 0 failures.

### Workstream 16.4: Automated Security Verification Runner & Certificate
- **Runner:** `scripts/run_phase16_verification.py`
- **Generator:** `scripts/generate_compliance_certificate.py`
- **Artifact:** `docs/ETP_SECURITY_VERIFICATION_CERTIFICATE.json`
- **What It Does:** Compiles verification findings into a canonical JSON structure, computes SHA-256 digest `38c7e1142e7030ba7baf7596b2833e2715c830500d333690e88413cc6a8f2080`, affixes a SECP256k1 digital signature, and verifies the signature in memory.

### Mandatory Tracked Limitations (Honest Academic Reporting)
1. **Transaction Table Tampering Coverage:** `run_db_monitor.py` currently monitors `bank_accounts`, not `transactions`. Forged transaction row insertions are not currently detected by the monitor daemon.
2. **Surveillance Latency Assertion:** The 5-second polling interval is configured, but there is no explicit automated timing test asserting `assert elapsed <= 5.0`.
3. **Revocation Fail-Open Behavior:** In `redis_adapter.py:136-142`, if Redis connection fails during `is_key_revoked()`, it logs the error and returns `False` (fails open).
4. **In-Memory Replay Fallback is Process-Local:** If Redis is down, the fallback memory lock is isolated to a single Python process and cannot protect multiple worker processes.
5. **Attestation Key Separation:** The compliance certificate is signed with `system_b_private.pem`, which is the operational transaction key, rather than a separate administrative CA key.
6. **Hyperledger Fabric Simulation:** Runs with `ETP_FABRIC_OFFLINE=1`; proofs are cached in Redis, not committed to live distributed peer consensus.

---

# Chapter H — Exact Windows Setup & PowerShell Runbook

### Step 1: Open PowerShell in Project Root
```powershell
cd c:\Enterprise-Trust-Platform
```
*Verification:* Run `pwd` to ensure path is `c:\Enterprise-Trust-Platform`.

### Step 2: Verify Python Environment
```powershell
.\venv\Scripts\python.exe --version
```
*Expected Output:* `Python 3.12.x`.

### Step 3: Inspect Dependencies (Non-Mutating)
```powershell
.\venv\Scripts\pip.exe list
```
*Verification:* Confirm `fastapi`, `uvicorn`, `psycopg2-binary`, `redis`, `cryptography`, and `pytest` are installed. Do not run `pip install --upgrade`.

### Step 4: Check Docker Infrastructure
```powershell
docker compose ps
```
*Expected Output:* Both `etp_postgres` (Port 5433) and `etp_redis` (Port 6379) are in `Up` status.

### Step 5: Start System A Gateway (Terminal 1)
```powershell
cd c:\Enterprise-Trust-Platform\system_a_trust_core
..\venv\Scripts\python -m uvicorn app.main:app --host 0.0.0.0 --port 8001
```
*Expected Output:* `Uvicorn running on http://0.0.0.0:8001 (Press CTRL+C to quit)`.

### Step 6: Start System A SOC Dashboard (Terminal 2)
```powershell
cd c:\Enterprise-Trust-Platform
.\venv\Scripts\python system_a_trust_core\app\ui\admin_dashboard.py
```
*Expected Output:* The Security Operations Center desktop window opens and connects to Port 8001.

### Step 7: Launch System B FinTech Terminal (Terminal 3)
```powershell
cd c:\Enterprise-Trust-Platform
.\venv\Scripts\python system_b_fintech\app\main.py
```
*Expected Output:* TrustBank Desktop Terminal opens displaying the login view with demo persona selector.

### Step 8: Start Autonomous DB Monitor (Terminal 4)
```powershell
cd c:\Enterprise-Trust-Platform
.\venv\Scripts\python scripts\run_db_monitor.py
```
*Expected Output:* `Starting ETP Independent Database Monitoring Agent (Continuous Mode)...`.

### Step 9: Run Safe Automated Unit Tests [READ-ONLY]
```powershell
.\venv\Scripts\python -m pytest tests/unit -v
```
*Expected Output:* 213 unit tests passed in ~25 seconds. Zero database mutation.

### Step 10: Run Safe Integration Tests [REQUIRES TEST DB]
```powershell
.\venv\Scripts\python -m pytest tests/integration -v
```
*Expected Output:* 69 integration tests passed in ~50 seconds.

### Step 11: Run Dedicated Security Tests [CONTROLLED SIMULATIONS]
```powershell
.\venv\Scripts\python -m pytest tests/security -v
```
*Expected Output:* 16 security regression tests passed in ~20 seconds.

### Step 12: Verify Certificate Cryptographically in Memory [READ-ONLY]
```powershell
.\venv\Scripts\python -c "
import json, sys
sys.path.insert(0, 'sdk_python')
from etp_sdk.canonicalizer import Canonicalizer
from etp_sdk.hasher import Hasher
from etp_sdk.crypto_signer import CryptoSigner

with open('docs/ETP_SECURITY_VERIFICATION_CERTIFICATE.json', 'r', encoding='utf-8') as f:
    data = json.load(f)

cert_data = data['certificate']
canonical_bytes = Canonicalizer.canonicalize(cert_data)
recomputed_digest = Hasher.hash_sha256(canonical_bytes)
claimed_digest = data['attestation']['certificate_sha256']
pub_key = CryptoSigner.load_public_key(data['attestation']['signer_public_key_pem'].encode('utf-8'))
is_valid = CryptoSigner.verify_signature(pub_key, data['attestation']['signature_hex'], claimed_digest)

print(f'Digest Matches:   {recomputed_digest == claimed_digest}')
print(f'Signature Valid:  {is_valid}')
"
```
*Expected Output:* `Digest Matches: True` and `Signature Valid: True`.

---

# Chapter I — Safe Testing & Verification Matrix

| Test Suite / Command | Preconditions | Expected Result | What It Proves | What It Does NOT Prove | Mutation Risk | Safe Environment Required |
|:---|:---|:---|:---|:---|:---:|:---|
| `pytest tests/unit` | Virtual environment active | 213 passed | Correctness of controller logic, canonicalizer, hashing, and password hashing | Does not test real PostgreSQL network connectivity | **NONE (Read-Only)** | Any development environment |
| `pytest tests/integration` | Docker PostgreSQL running (port 5433) | 69 passed | Real database queries, schema validity, atomic transactions, and session lifecycle | Does not test multi-node distributed consensus | **LOW (Uses test data)** | Local Docker test container (`etp_db`) |
| `pytest tests/security` | PostgreSQL & Redis running | 16 passed | Replay rejection (409), tamper detection, key revocation (403), baseline invariance | Does not test live Hyperledger Fabric peer consensus | **MEDIUM (Controlled synthetic accounts)** | Local Docker test container only; NEVER run on production DB |
| `scripts/run_phase16_verification.py` | Full infrastructure online | All 6 stages passed, 298 passed tests | End-to-end platform integrity, invariance, and certificate generation | Does not constitute external accredited audit | **MEDIUM (Executes tamper simulation)** | Local isolated development environment |
| `scripts/generate_compliance_certificate.py` | System B keys in `infra/crypto/keys/` | Exit code 0, certificate generated | Valid in-memory canonicalization, SHA-256 hash, and ECDSA signature | Does not validate regulatory PCI-DSS compliance | **LOW (Overwrites certificate JSON)** | Local development environment |

---

# Chapter J — Comprehensive Troubleshooting Guide

1. **`psycopg2.OperationalError: could not connect to server`:**
   - *Cause:* PostgreSQL Docker container is stopped or mapped to wrong port.
   - *Fix:* Run `docker compose ps`. Ensure `etp_postgres` is running. Check port mapping is `5433:5432` in `docker-compose.yml`.
2. **`redis.exceptions.ConnectionError: Error 10061 connecting to localhost:6379`:**
   - *Cause:* Redis container is offline.
   - *Fix:* Run `docker compose up -d redis`. In offline mode, System A will gracefully use in-memory fallback.
3. **`_tkinter.TclError: Can't find a usable init.tcl` or Tkinter setup failures:**
   - *Cause:* Windows Python cannot find Tcl/Tk system libraries.
   - *Fix:* Ensure `TCL_LIBRARY` and `TK_LIBRARY` environment variables point to your Python `tcl` folder:
     ```powershell
     $env:TCL_LIBRARY = "C:\Users\User\AppData\Local\Programs\Python\Python312\tcl\tcl8.6"
     $env:TK_LIBRARY  = "C:\Users\User\AppData\Local\Programs\Python\Python312\tcl\tk8.6"
     ```
4. **`Uvicorn Port 8001 already in use`:**
   - *Cause:* A previously orphaned System A gateway process is still running in the background.
   - *Fix:* In PowerShell, find the PID: `Get-NetTCPConnection -LocalPort 8001` and terminate it: `Stop-Process -Id <PID>`.
5. **`psycopg2.errors.InsufficientPrivilege: permission denied for table audit_logs`:**
   - *Cause:* The application role `etp_app_user` attempted an `UPDATE`, `DELETE`, or `TRUNCATE` on `audit_logs`.
   - *Fix:* This is the intended least-privilege security behavior! If a test expects to delete audit records, it must run as `etp_admin` or respect audit immutability.
6. **Unexpected Git Working Tree Changes:**
   - *Rule:* Never run `git reset --hard` or `git clean -fd` as a first-line fix. Inspect changes with `git status --short` and `git diff`.

---

# Chapter K — Demonstration Script & Mentor Viva Defense

### 10-Minute Live Mentor Demonstration Script

```
+====================================================================================================+
|                                  RECOMMENDED 4-TERMINAL LAYOUT                                     |
|                                                                                                    |
|  [TERMINAL 1: System A Gateway]                  [TERMINAL 2: SOC Admin Dashboard]                 |
|  cd system_a_trust_core                          python system_a_trust_core/app/ui/admin_dashboard.py|
|  uvicorn app.main:app --port 8001                (Desktop window showing real-time alerts)         |
|                                                                                                    |
|  [TERMINAL 3: System B FinTech Terminal]         [TERMINAL 4: Attack & Surveillance Monitor]       |
|  python system_b_fintech/app/main.py             python scripts/run_db_monitor.py                  |
|  (Desktop banking terminal for transfers)        (Continuous background integrity scanner)         |
+====================================================================================================+
```

1. **Minute 0–2: Problem Statement & Architecture**
   - Point to Chapter B diagram. Explain the insider threat: why normal databases cannot defend against rogue DBAs.
2. **Minute 2–4: Legitimate Financial Workflow**
   - In Terminal 3 (FinTech App), log in as `alice` (Customer). Show account balances ($1,300.00 in Savings).
   - Execute an internal transfer of \$100.00 to `bob`. Show the immediate balance deduction.
   - Explain atomic audit persistence: the transfer and audit entry committed together in PostgreSQL.
3. **Minute 4–6: The Insider Attack Simulation (The "Wow" Moment)**
   - Open Terminal 4. Pretend to be a rogue DBA with raw `psql` access. Run:
     ```powershell
     docker exec -it etp_postgres psql -U etp_admin -d etp_db -c "UPDATE bank_accounts SET balance = 1000000.00 WHERE account_id = 'ACC1023';"
     ```
   - Watch Terminal 4 (DB Monitor): within 5 seconds, it detects that the database balance contradicts the audit proof and transmits an alert.
4. **Minute 6–8: SOC Alert & Forensic Telemetry**
   - Look at Terminal 2 (SOC Dashboard): A bright red alert row appears: `CRITICAL | bank_accounts | ACC1023`.
   - Click the alert row. Show the mentor the side-by-side JSON comparison:
     - `TRUSTED STATE: {"balance": "1200.0000"}`
     - `COMPROMISED STATE: {"balance": "1000000.0000"}`
5. **Minute 8–10: Cryptographic Certificate & Honest Limitations**
   - Show `docs/ETP_SECURITY_VERIFICATION_CERTIFICATE.json`. Run the in-memory verification script to prove signature validity.
   - Explain honest limitations: Fabric is currently in offline simulation mode (`ETP_FABRIC_OFFLINE=1`), and the security certificate is a technical test attestation, not an accredited PCI-DSS certification.

### Frequently Asked Mentor / Viva Questions & Model Answers

- **Q1: "Why not just use database triggers to prevent tampering?"**
  - *Model Answer:* "Triggers run inside the database engine and are controlled by database permissions. A superuser DBA can simply execute `ALTER TABLE bank_accounts DISABLE TRIGGER ALL;`, modify the balance, and re-enable triggers. ETP places the cryptographic verification external to the database using SECP256k1 digital signatures and an independent surveillance agent."
- **Q2: "Why do you use RFC 8785 JSON canonicalization?"**
  - *Model Answer:* "In standard JSON, key order is non-deterministic. `{'a': 1, 'b': 2}` and `{'b': 2, 'a': 1}` represent identical data but produce completely different SHA-256 hashes. RFC 8785 lexicographically sorts keys and normalizes whitespace, guaranteeing that identical financial states always produce identical hashes."
- **Q3: "What is the difference between your offline simulation and real blockchain consensus?"**
  - *Model Answer:* "In offline mode (`ETP_FABRIC_OFFLINE=1`), cryptographic proof validation (canonicalization, hashing, ECDSA signing) is fully executed in Python, and proofs are cached in Redis, returning `fabric_committed: False`. In live mode, invoke commands dispatch through WSL Ubuntu to Hyperledger Fabric orderers and peers."
- **Q4: "Can an attacker tamper with the audit logs too?"**
  - *Model Answer:* "We enforce two layers of defense. First, database least-privilege: the application user has `UPDATE`, `DELETE`, and `TRUNCATE` revoked on `audit_logs`. Second, every audit log payload is signed with an asymmetric private key and sent to System A; even if a superuser alters the audit table, the hash of that altered row will fail signature verification against System B's public key."

---

# Chapter L — Security Glossary & Sequential Learning Roadmap

### 1. Essential Security Glossary
1. **ACID:** Atomicity, Consistency, Isolation, Durability. Standard database transaction properties.
2. **Asymmetric Cryptography:** Encryption/signing using a mathematically linked key pair (private key to sign, public key to verify).
3. **Canonicalization:** Standardizing data format (RFC 8785) so equivalent data structures yield identical binary representations.
4. **Default-Deny:** A security principle where access is forbidden unless explicitly permitted.
5. **Digest / Hash:** A fixed-length output (e.g., 256 bits for SHA-256) computed from variable-length input. One-way and deterministic.
6. **ECDSA:** Elliptic Curve Digital Signature Algorithm. A digital signing algorithm based on elliptic curve mathematics.
7. **Fail-Closed vs. Fail-Open:** Fail-closed rejects operations upon system error (secure); fail-open allows operations (insecure).
8. **Fingerprint:** A deterministic SHA-256 hash representing a specific data divergence or state mismatch.
9. **HMAC:** Hash-Based Message Authentication Code. Combines a secret key with a cryptographic hash function.
10. **HSM:** Hardware Security Module. Dedicated tamper-resistant physical hardware for storing cryptographic keys.
11. **Idempotency:** A property where executing an operation multiple times produces the identical result as executing it once.
12. **Invariance:** A guarantee that baseline data remains completely unaltered before and after an operation.
13. **Least Privilege:** Giving a user or process only the minimum permissions necessary to perform its job.
14. **Non-Repudiation:** The inability of a signer to deny the authenticity of their signature on a message.
15. **Outbox Pattern:** Spooling messages locally to disk/database before dispatching to external networks, preventing data loss.
16. **PBKDF2:** Password-Based Key Derivation Function 2. Stretches passwords with thousands of hash iterations to prevent brute-forcing.
17. **RBAC:** Role-Based Access Control. Restricting system access based on the user's role (Customer, Ops, Compliance, Admin).
18. **Replay Attack:** Retransmitting a previously captured valid transaction to fraudulently duplicate the action.
19. **Salt:** Random data added to a password before hashing to ensure identical passwords produce unique hashes.
20. **SECP256k1:** The specific Koblitz elliptic curve parameters used by Bitcoin, Ethereum, and ETP.
21. **SHA-256:** Secure Hash Algorithm 256-bit, designed by the NSA.
22. **Zero-Touch Interception:** Capturing and protecting database operations transparently via middleware without altering business logic.
23. **Zero-Trust:** A security model requiring strict verification for every entity, even those inside the network perimeter.

### 2. Recommended 9-Step Sequential Learning Roadmap

```
Step 1: Python Architecture & Entry Points
├── Inspect system_b_fintech/app/main.py (Desktop Terminal entry)
└── Inspect system_a_trust_core/app/main.py (FastAPI Gateway entry)
        │
        ▼
Step 2: Database Schema & Relational Models
├── Inspect infra/sql/02_full_fintech_schema.sql (17 core tables)
└── Inspect infra/sql/03_phase15_schema_enhancements.sql (Indexes & Grants)
        │
        ▼
Step 3: Atomic Transactions & Business Workflows
├── Read system_b_fintech/app/controllers/customer_controller.py
└── Trace transfer_funds() to understand ACID commit/rollback boundaries
        │
        ▼
Step 4: Authentication, Hashing & Session Lifecycle
├── Inspect system_b_fintech/app/controllers/auth_controller.py
└── Review PBKDF2 password derivation (600,000 iterations) and session timeout
        │
        ▼
Step 5: Atomic Audit Logging & Local Outbox Pattern
├── Read system_b_fintech/app/utils/audit_logger.py
└── Understand why db_conn=conn is used for atomic financial persistence
        │
        ▼
Step 6: Cryptographic Engine & Canonicalization
├── Inspect sdk_python/etp_sdk/canonicalizer.py (RFC 8785)
├── Inspect sdk_python/etp_sdk/hasher.py (SHA-256)
└── Inspect sdk_python/etp_sdk/crypto_signer.py (SECP256k1 ECDSA)
        │
        ▼
Step 7: System A Security Gateway & Replay Protection
├── Trace POST /api/v1/trust/proof in system_a_trust_core/app/main.py
└── Inspect claim_proof_slot() in redis_adapter.py (SET NX atomic reservation)
        │
        ▼
Step 8: Autonomous Surveillance & SOC Incident Alerting
├── Inspect scripts/run_db_monitor.py (continuous balance reconciliation)
├── Trace POST /api/v1/incidents in system_a_trust_core/app/services/alert_engine.py
└── Inspect system_a_trust_core/app/ui/admin_dashboard.py (Desktop SOC display)
        │
        ▼
Step 9: Security Testing, Attack Simulations & Verification Certificate
├── Run and study tests/security/test_tamper_simulation.py (Workstream 16.1)
├── Run and study tests/security/test_network_replay_attacks.py (Workstream 16.2)
├── Run and study tests/security/test_key_rotation_stress.py (Workstream 16.3)
└── Inspect scripts/generate_compliance_certificate.py (Workstream 16.4)
```

---
*End of Enterprise Trust Platform (ETP) Complete Project Guide.*  
*Generated on 2026-10-26 in compliance with strict read-only audit and educational requirements.*
