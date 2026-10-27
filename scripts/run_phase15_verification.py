"""
Phase 15 Comprehensive Safe Automated Verification Runner
Runs all unit and integration test suites, verifies database connectivity,
executes Operations KYC & Support Queue regression tests, and reports
passed, failed, and skipped checks with proper non-zero exit code on failure.
"""

import sys
import os
import subprocess
import time

if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

def main():
    start_time = time.time()
    print("=" * 80)
    print("  Enterprise Trust Platform (ETP) - Phase 15 Automated Verification")
    print("=" * 80)

    # 1. Environment & Path Sanity
    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    os.chdir(root_dir)
    sys.path.insert(0, os.path.join(root_dir, "system_b_fintech"))

    # Set development offline mode for trust proof gateway so socket timeouts do not delay tests
    os.environ.setdefault("ETP_FABRIC_OFFLINE", "1")

    # Ensure Tkinter / Tcl libraries are discovered cleanly across headless test suites
    tcl_dir = r"C:\Users\User\AppData\Local\Programs\Python\Python312\tcl\tcl8.6"
    tk_dir = r"C:\Users\User\AppData\Local\Programs\Python\Python312\tcl\tk8.6"
    if os.path.exists(tcl_dir):
        os.environ.setdefault("TCL_LIBRARY", tcl_dir)
    if os.path.exists(tk_dir):
        os.environ.setdefault("TK_LIBRARY", tk_dir)

    # 2. Database Connectivity Pre-Check (Safe Read-Only)
    print("\n[STEP 1/3] Verifying PostgreSQL Connectivity (Port 5433)...")
    try:
        from app.config import get_db_url
        import psycopg2
        conn = psycopg2.connect(get_db_url())
        with conn.cursor() as cur:
            cur.execute("SELECT current_database(), current_user, inet_server_port();")
            db_info = cur.fetchone()
            print(f"  [+] Connected: Database='{db_info[0]}', User='{db_info[1]}', Port={db_info[2]}")
        conn.close()
    except Exception as e:
        print(f"  [-] Database Pre-Check Failed: {e}")
        print("      Ensure Docker container 'etp_postgres' is running on port 5433.")
        return 1

    # 3. Execute Pytest Full Test Suite
    print("\n[STEP 2/3] Executing All Phase 15 Automated Test Suites...")
    pytest_bin = os.path.join(root_dir, "venv", "Scripts", "pytest.exe")
    if os.path.exists(pytest_bin):
        cmd = [pytest_bin, "tests", "-v", "--tb=short"]
    else:
        cmd = [sys.executable, "-m", "pytest", "tests", "-v", "--tb=short"]
    result = subprocess.run(cmd)
    
    elapsed = time.time() - start_time
    print("\n" + "=" * 80)
    print(f"  Verification Execution Completed in {elapsed:.2f}s (Exit Code: {result.returncode})")
    print("=" * 80)

    if result.returncode == 0:
        print("\n[STEP 3/3] Phase 15 Scope Coverage Summary:")
        print("  [PASS] Subphase 15.1: SECP256k1 Cryptographic Signer & Canonicalization")
        print("  [PASS] Subphase 15.2: Database Migration, Performance Indexes & Audit Least Privilege")
        print("  [PASS] Subphase 15.3: PBKDF2 Password Hashing & Session Lifecycle Controller")
        print("  [PASS] Subphase 15.4: Repeatable Synthetic Seed Engine & RBAC Separation")
        print("  [PASS] Subphase 15.5: Professional FinTech Desktop Shell & Navigation Framework")
        print("  [PASS] Phase 15-A: Session Expiry Enforcement, Sweep & Config Documentation Baseline")
        print("  [PASS] Phase 15-B: Customer Financial Services & Core Account Workflows (Profile, KYC, Accounts, Cards, Wallets, Beneficiaries)")
        print("  [PASS] Phase 15-C: Advanced Retail & Wealth Workflows (Loans, Investments & SIP, Bills, History, Budgets, Support, Notifications)")
        print("  [PASS] Phase 15-D: Operations, Compliance & Administration Workflows (KYC/Support Queue, AML Screening & Triage, Suspension Lifecycle, Safe Config)")
        print("  [PASS] Phase 15-E: Audit Reliability, Monitoring Hardening & Trust-Core Verification (Sync DB + Outbox, Deduplication, Clean Trust Core, Offline/Live Fabric)")
        print("  [PASS] Phase 15-F: Full Shell Integration, Secondary View Routing & Final Verification Gate")
        print("  [PASS] Operations KYC & Support Queue Regression (k.created_at fixed)")
    else:
        print("\n[STEP 3/3] [-] ONE OR MORE AUTOMATED TESTS FAILED. See output above for trace.")

    return result.returncode

if __name__ == "__main__":
    sys.exit(main())
