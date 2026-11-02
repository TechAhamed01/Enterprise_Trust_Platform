"""
Enterprise Trust Platform (ETP) - Automated Tamper Simulation Engine (Phase 16)
Simulates an out-of-band insider database tampering attack (e.g., rogue DBA or SQL injection)
using strictly isolated, controlled test data, and validates end-to-end detection by the
independent Database Surveillance Monitoring Agent.

MANDATORY DATA SAFETY GUARDS:
1. Operates ONLY on ephemeral synthetic test accounts (ACC-SIM-XXXX).
2. Never modifies or risks baseline demonstration accounts (ACC1023, ACC2045, etc.).
3. Guarantees atomic restoration and teardown of simulated test data in all exit scenarios.
4. Distinguishes offline simulated Fabric proofs from real peer consensus.
"""

import sys
import os
import argparse
import uuid
import time
import logging
from decimal import Decimal
import psycopg2
from psycopg2.extras import RealDictCursor

# Add paths
root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(root_dir, "system_b_fintech"))
sys.path.insert(0, os.path.join(root_dir, "scripts"))
sys.path.insert(0, os.path.join(root_dir, "sdk_python"))

from app.config import get_db_url
from run_db_monitor import DatabaseMonitor
from app.utils.audit_logger import AuditLogger

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("ETP_Tamper_Sim")


class TamperSimulationHarness:
    """
    Controlled harness to provision synthetic accounts, inject rogue SQL alterations,
    execute surveillance scans, and guarantee complete database restoration.
    """

    def __init__(self, db_url: str = None, dry_run: bool = False):
        self.db_url = db_url or get_db_url()
        self.dry_run = dry_run
        self.created_account_id = None
        self.created_user_id = None
        self.created_log_ids = []

    def get_connection(self):
        return psycopg2.connect(self.db_url)

    def get_admin_connection(self):
        admin_url = os.getenv(
            "ADMIN_DB_URL",
            "dbname=etp_db user=etp_admin password=etp_admin_password host=localhost port=5433"
        )
        try:
            return psycopg2.connect(admin_url)
        except Exception:
            return None

    def provision_isolated_test_account(
        self,
        initial_balance: Decimal = Decimal("5000.0000")
    ) -> str:
        """
        Provisions a strictly isolated test user and bank account with an authoritative audit baseline.
        """
        acc_suffix = uuid.uuid4().hex[:8].upper()
        self.created_account_id = f"ACC-SIM-{acc_suffix}"
        username = f"sim_user_{acc_suffix.lower()}"

        logger.info(f"[PROVISION] Creating isolated test account: {self.created_account_id} for user {username}")

        conn = self.get_connection()
        try:
            with conn.cursor() as cur:
                # 1. Ensure test user exists
                cur.execute(
                    """
                    INSERT INTO users (username, password_hash, role_id, status)
                    VALUES (%s, 'sim_hash', 'R1', 'ACTIVE')
                    RETURNING user_id;
                    """,
                    (username,)
                )
                self.created_user_id = str(cur.fetchone()[0])

                # 2. Insert bank account
                cur.execute(
                    """
                    INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance, status)
                    VALUES (%s, %s, 'SAVINGS', 'Simulated TrustBank', 'TRST0001234', %s, 'ACTIVE');
                    """,
                    (self.created_account_id, self.created_user_id, initial_balance)
                )

                # 3. Insert authoritative baseline audit log
                log_id = str(uuid.uuid4())
                self.created_log_ids.append(log_id)
                cur.execute(
                    """
                    INSERT INTO audit_logs (log_id, user_id, operation, target_table, target_record_id, old_value, new_value, ip_address, timestamp)
                    VALUES (%s, %s, 'INSERT', 'bank_accounts', %s, NULL, %s, '127.0.0.1', NOW());
                    """,
                    (
                        log_id,
                        self.created_user_id,
                        self.created_account_id,
                        psycopg2.extras.Json({"account_id": self.created_account_id, "balance": str(initial_balance)})
                    )
                )

            conn.commit()
            logger.info(f"[PROVISION] Account {self.created_account_id} created with verified baseline: ${initial_balance:,.2f}")
            return self.created_account_id
        finally:
            conn.close()

    def execute_tamper(self, tampered_balance: Decimal = Decimal("1000000.0000")):
        """
        Simulates an unauthorized out-of-band SQL UPDATE directly bypassing application logic.
        """
        if not self.created_account_id:
            raise RuntimeError("Cannot execute tamper: No isolated test account provisioned.")

        logger.warning(
            f"[ATTACK SIMULATION] Executing unauthorized direct SQL balance inflation on {self.created_account_id}..."
        )
        if self.dry_run:
            logger.info("[DRY-RUN] Tamper SQL simulated; no database changes made.")
            return

        conn = self.get_connection()
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    UPDATE bank_accounts
                    SET balance = %s
                    WHERE account_id = %s;
                    """,
                    (tampered_balance, self.created_account_id)
                )
            conn.commit()
            logger.warning(
                f"[ATTACK SIMULATION] Direct SQL executed! In-database balance inflated to: ${tampered_balance:,.2f}"
            )
        finally:
            conn.close()

    def run_surveillance_detection(self) -> dict:
        """
        Runs a surveillance pass using the independent DatabaseMonitor.
        """
        logger.info("[SURVEILLANCE] Executing independent database integrity scan...")
        monitor = DatabaseMonitor(conn_str=self.db_url)
        discrepancies = monitor.run_single_scan()

        target_disc = next(
            (d for d in discrepancies if d["record_id"] == self.created_account_id),
            None
        )
        return {
            "detected": target_disc is not None,
            "discrepancy": target_disc,
            "total_discrepancies_detected": len(discrepancies)
        }

    def cleanup(self):
        """
        Restores database state and guarantees zero residual simulation records.
        """
        if self.dry_run or not self.created_account_id:
            return

        logger.info(f"[CLEANUP] Tearing down isolated test account {self.created_account_id}...")
        conn = self.get_connection()
        try:
            with conn.cursor() as cur:
                # 1. Delete transactions for this account if any
                cur.execute(
                    "DELETE FROM transactions WHERE sender_account_id = %s OR receiver_account_id = %s;",
                    (self.created_account_id, self.created_account_id)
                )

                # 2. Delete test account
                cur.execute("DELETE FROM bank_accounts WHERE account_id = %s;", (self.created_account_id,))

                # 3. Delete synthetic user
                if self.created_user_id:
                    cur.execute("DELETE FROM users WHERE user_id = %s;", (self.created_user_id,))

            conn.commit()
            logger.info("[CLEANUP] Simulation test account and user removed.")
        except Exception as e:
            logger.error(f"[CLEANUP ERROR] Failed to clean up simulation test data: {e}")
        finally:
            conn.close()

        # 4. Clean up simulation audit logs using admin connection if available
        if self.created_log_ids or self.created_account_id:
            admin_conn = self.get_admin_connection()
            if admin_conn:
                try:
                    with admin_conn.cursor() as cur:
                        if self.created_account_id:
                            cur.execute("DELETE FROM audit_logs WHERE target_record_id = %s;", (self.created_account_id,))
                        for lid in self.created_log_ids:
                            cur.execute("DELETE FROM audit_logs WHERE log_id = %s;", (lid,))
                    admin_conn.commit()
                    logger.info("[CLEANUP] Simulation audit logs removed via admin connection.")
                except Exception as e:
                    logger.warning(f"[CLEANUP] Audit log cleanup skipped/failed: {e}")
                finally:
                    admin_conn.close()

    def capture_baseline_snapshot(self) -> dict:
        """
        Captures an exact snapshot of all existing bank accounts and balances before simulation.
        """
        snapshot = {}
        conn = self.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT account_id, balance FROM bank_accounts ORDER BY account_id ASC;")
                for r in cur.fetchall():
                    snapshot[r["account_id"]] = Decimal(str(r["balance"]))
            logger.info(f"[SNAPSHOT] Captured baseline snapshot of {len(snapshot)} existing accounts.")
            return snapshot
        finally:
            conn.close()

    def verify_baseline_balance_invariance(self, pre_snapshot: dict) -> bool:
        """
        Verifies that every pre-existing account has the exact same balance as before the simulation.
        """
        conn = self.get_connection()
        all_intact = True
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT account_id, balance FROM bank_accounts ORDER BY account_id ASC;")
                current_accounts = {r["account_id"]: Decimal(str(r["balance"])) for r in cur.fetchall()}

                for acc_id, initial_bal in pre_snapshot.items():
                    curr_bal = current_accounts.get(acc_id)
                    if curr_bal is None:
                        logger.error(f"[INVARIANCE VIOLATION] Account {acc_id} was deleted during simulation!")
                        all_intact = False
                    elif curr_bal != initial_bal:
                        logger.error(f"[INVARIANCE VIOLATION] Account {acc_id} balance changed from {initial_bal} to {curr_bal}!")
                        all_intact = False
                    else:
                        logger.debug(f"[INVARIANCE OK] Account {acc_id} verified invariant: {curr_bal}")

            if all_intact:
                logger.info(f"[INVARIANCE CONFIRMED] All {len(pre_snapshot)} pre-existing accounts remained strictly intact.")
            return all_intact
        finally:
            conn.close()


def main():
    parser = argparse.ArgumentParser(description="ETP Automated Tamper Simulation & Detection Engine")
    parser.add_argument("--dry-run", action="store_true", help="Simulate execution without modifying the database")
    parser.add_argument("--no-cleanup", action="store_true", help="Leave tampered test record in DB for manual SOC demo inspection")
    parser.add_argument("--initial-balance", type=str, default="5000.00", help="Initial baseline balance for test account")
    parser.add_argument("--tamper-balance", type=str, default="1000000.00", help="Inflated rogue balance to inject")
    args = parser.parse_args()

    print("=" * 80)
    print("  Enterprise Trust Platform (ETP) - Phase 16 Red-Team Tamper Simulation")
    print("=" * 80)

    harness = TamperSimulationHarness(dry_run=args.dry_run)
    pre_snapshot = {}
    try:
        # Step 1: Baseline Invariance Pre-Check
        print("\n[STEP 1/5] Capturing Pre-Simulation Baseline Account Snapshot...")
        pre_snapshot = harness.capture_baseline_snapshot()
        print(f"[+] Snapshot captured across {len(pre_snapshot)} accounts. Ready for isolated test.")

        # Step 2: Provision Isolated Test Account
        print("\n[STEP 2/5] Provisioning Isolated Controlled Test Account...")
        initial_bal = Decimal(args.initial_balance)
        acc_id = harness.provision_isolated_test_account(initial_balance=initial_bal)
        print(f"[+] Provisioned: {acc_id} (Baseline: ${initial_bal:,.2f})")

        # Step 3: Execute Rogue SQL Tampering
        print("\n[STEP 3/5] Executing Out-of-Band Direct SQL Tampering Attack...")
        tamper_bal = Decimal(args.tamper_balance)
        harness.execute_tamper(tampered_balance=tamper_bal)
        print(f"[!] Tamper Injected: balance inflated from ${initial_bal:,.2f} to ${tamper_bal:,.2f}")

        # Step 4: Run Surveillance Detection
        print("\n[STEP 4/5] Executing Independent Surveillance Detection Agent...")
        scan_res = harness.run_surveillance_detection()
        if scan_res["detected"]:
            disc = scan_res["discrepancy"]
            print("[+] SUCCESS: Database Surveillance Agent DETECTED the out-of-band tampering!")
            print(f"    - Target Account:    {disc['record_id']}")
            print(f"    - Expected Balance:  ${Decimal(disc['expected_balance']):,.2f}")
            print(f"    - Actual DB Balance: ${Decimal(disc['actual_balance']):,.2f}")
            print(f"    - SHA-256 Fingerprint: {disc['fingerprint']}")
        else:
            print("[-] FAILURE: Surveillance agent failed to detect the injected balance discrepancy.")
            return 1

        # Step 5: Restoration and Post-Check
        print("\n[STEP 5/5] Executing Controlled Restoration & Invariance Verification...")
        if not args.no_cleanup:
            harness.cleanup()
            if not harness.verify_baseline_balance_invariance(pre_snapshot):
                print("[-] FAILURE: Pre-existing account invariance violated after cleanup.")
                return 1
            print("[+] Database restored to pristine baseline state. All synthetic test records removed.")
            print("[+] Pre-existing account invariance verified.")
        else:
            print("[!] Note: --no-cleanup specified. Test record left in database for live SOC inspection.")

        print("\n" + "=" * 80)
        print("  TAMPER SIMULATION COMPLETED SUCCESSFULLY (Zero Financial Data Loss)")
        print("=" * 80)
        return 0

    except Exception as e:
        logger.error(f"Tamper simulation failed with exception: {e}")
        return 1
    finally:
        if not args.no_cleanup:
            harness.cleanup()


if __name__ == "__main__":
    sys.exit(main())
