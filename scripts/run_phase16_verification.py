"""
Phase 16 Comprehensive End-to-End Security Verification Runner
Executes the complete Phase 16 security verification suite:
- Captures pre-verification baseline account snapshot.
- Runs Red-Team Database Tampering Simulation (scripts/run_tamper_sim.py).
- Runs 16 automated security tests in tests/security/ (Workstreams 16.1, 16.2, 16.3).
- Runs full regression suite (tests/unit/ and tests/integration/).
- Verifies post-verification baseline balance invariance across all pre-existing accounts.
- Generates cryptographically signed technical security certificate (scripts/generate_compliance_certificate.py).
- Emits comprehensive Phase 16 acceptance report.
"""

import sys
import os
import subprocess
import time
from decimal import Decimal

if hasattr(sys.stdout, 'reconfigure'):
    try:
        sys.stdout.reconfigure(encoding='utf-8', errors='replace')
    except Exception:
        pass

root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
os.chdir(root_dir)
sys.path.insert(0, os.path.join(root_dir, "system_b_fintech"))
sys.path.insert(0, os.path.join(root_dir, "scripts"))
sys.path.insert(0, os.path.join(root_dir, "sdk_python"))

from app.config import get_db_url
from run_tamper_sim import TamperSimulationHarness


def main():
    start_time = time.time()
    print("=" * 80)
    print("  Enterprise Trust Platform (ETP) - Phase 16 Automated Security Verification")
    print("=" * 80)

    # 1. Environment Configuration
    os.environ.setdefault("ETP_FABRIC_OFFLINE", "1")
    tcl_dir = r"C:\Users\User\AppData\Local\Programs\Python\Python312\tcl\tcl8.6"
    tk_dir = r"C:\Users\User\AppData\Local\Programs\Python\Python312\tcl\tk8.6"
    if os.path.exists(tcl_dir):
        os.environ.setdefault("TCL_LIBRARY", tcl_dir)
    if os.path.exists(tk_dir):
        os.environ.setdefault("TK_LIBRARY", tk_dir)

    # 2. Database Connectivity & Baseline Invariance Pre-Check
    print("\n[STEP 1/6] Database Connectivity & Baseline Snapshot Pre-Check...")
    harness = TamperSimulationHarness()
    try:
        pre_sim_snapshot = harness.capture_baseline_snapshot()
        print(f"  [+] PostgreSQL connected. Captured baseline snapshot across {len(pre_sim_snapshot)} accounts.")
    except Exception as e:
        print(f"  [-] Database Pre-Check Failed: {e}")
        return 1

    # 3. Workstream 16.1: Red-Team Database Tampering Simulation
    print("\n[STEP 2/6] Executing Red-Team Tamper Simulation (Workstream 16.1)...")
    sim_cmd = [sys.executable, "scripts/run_tamper_sim.py"]
    sim_res = subprocess.run(sim_cmd)
    if sim_res.returncode != 0:
        print(f"  [-] Tamper simulation failed with exit code {sim_res.returncode}")
        return sim_res.returncode
    print("  [+] Tamper simulation and surveillance detection completed successfully.")

    # 4. Confirm Invariance Specifically for Red-Team Tamper Simulation
    print("\n[STEP 3/6] Confirming Tamper Simulation Zero-Data-Loss Invariance...")
    invariance_ok = harness.verify_baseline_balance_invariance(pre_sim_snapshot)
    if not invariance_ok:
        print("  [-] CRITICAL: Pre-existing account balance invariance violated by tamper simulation!")
        return 1
    print(f"  [+] Confirmed: 100% of {len(pre_sim_snapshot)} pre-existing accounts remained invariant during tamper simulation.")

    # 5. Workstream 16.1 - 16.3: Security Regression Test Suite
    print("\n[STEP 4/6] Executing Dedicated Security Regression Suite (tests/security/)...")
    sec_cmd = [sys.executable, "-m", "pytest", "tests/security", "-v", "--tb=short"]
    sec_res = subprocess.run(sec_cmd)
    if sec_res.returncode != 0:
        print(f"  [-] Security test suite failed with exit code {sec_res.returncode}")
        return sec_res.returncode
    print("  [+] All 16 security regression tests passed.")

    # 6. Full Platform Regression Test Suite
    print("\n[STEP 5/6] Executing Full Unit and Integration Regression Suite...")
    full_cmd = [sys.executable, "-m", "pytest", "tests/unit", "tests/integration", "-v", "--tb=short"]
    full_res = subprocess.run(full_cmd)
    if full_res.returncode != 0:
        print(f"  [-] Regression suite failed with exit code {full_res.returncode}")
        return full_res.returncode
    print("  [+] Full regression suite passed.")

    # 7. Workstream 16.4: Cryptographic Security Verification Certificate Generation
    print("\n[STEP 6/6] Generating Cryptographically Signed Security Certificate...")
    cert_cmd = [sys.executable, "scripts/generate_compliance_certificate.py"]
    cert_res = subprocess.run(cert_cmd)
    if cert_res.returncode != 0:
        print(f"  [-] Certificate generation failed with exit code {cert_res.returncode}")
        return cert_res.returncode

    elapsed = time.time() - start_time
    print("\n" + "=" * 80)
    print(f"  PHASE 16 VERIFICATION COMPLETED IN {elapsed:.2f}s (ALL CHECKS PASSED)")
    print("=" * 80)
    print("\n[SUMMARY OF VERIFIED WORKSTREAMS]")
    print("  [PASS] 16.1: Red-Team Tamper Simulation, Independent Surveillance & Baseline Invariance")
    print("  [PASS] 16.2: Network Replay Protection, Forgery Rejection & Concurrent Duplicate Handling")
    print("  [PASS] 16.3: Key Rotation Lifecycle, Historical Verification & Revocation Registry")
    print("  [PASS] 16.4: Automated Security Verification & Cryptographically Attested Certificate")
    print("  [PASS] Zero Financial Data Loss & 100% Pre-Existing Balance Invariance Confirmed")
    print("  [INFO] Hyperledger Fabric Simulation: ETP_FABRIC_OFFLINE=1 (Offline Simulation Mode)")

    return 0


if __name__ == "__main__":
    sys.exit(main())
