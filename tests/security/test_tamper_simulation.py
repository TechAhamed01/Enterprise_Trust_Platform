"""
Security Regression Tests: Database Tampering Simulation & Invariance (Phase 16 Workstream 16.1)
Verifies:
- Isolated test data creation and non-destructive red-team simulation.
- Detection of out-of-band direct SQL balance inflation and deflation by DatabaseMonitor.
- Stable SHA-256 state discrepancy fingerprint generation.
- Guaranteed teardown and database baseline invariance across all pre-existing financial accounts.
- PostgreSQL least-privilege immutability enforcement on audit_logs (DELETE, UPDATE, TRUNCATE blocked for etp_app_user).
"""

import sys
import os
import uuid
import pytest
from decimal import Decimal
import psycopg2
import psycopg2.errors

root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)
scripts_dir = os.path.join(root_dir, "scripts")
if scripts_dir not in sys.path:
    sys.path.insert(0, scripts_dir)
fintech_dir = os.path.join(root_dir, "system_b_fintech")
if fintech_dir not in sys.path:
    sys.path.insert(0, fintech_dir)

from run_tamper_sim import TamperSimulationHarness
from run_db_monitor import DatabaseMonitor
from app.config import get_db_url


class TestTamperSimulationWorkstream16_1:
    """Workstream 16.1: Database Tampering Simulations & Baseline Invariance."""

    def test_tamper_simulation_detects_balance_inflation(self):
        """Verifies synthetic account balance inflation is caught by DatabaseMonitor with exact fingerprint."""
        harness = TamperSimulationHarness()
        pre_snapshot = harness.capture_baseline_snapshot()
        initial_bal = Decimal("5000.0000")
        tamper_bal = Decimal("1000000.0000")

        try:
            acc_id = harness.provision_isolated_test_account(initial_balance=initial_bal)
            assert acc_id.startswith("ACC-SIM-")

            harness.execute_tamper(tampered_balance=tamper_bal)

            scan_res = harness.run_surveillance_detection()
            assert scan_res["detected"] is True, "Database surveillance failed to detect balance inflation!"
            disc = scan_res["discrepancy"]
            assert disc["record_id"] == acc_id
            assert Decimal(disc["expected_balance"]) == initial_bal
            assert Decimal(disc["actual_balance"]) == tamper_bal
            assert len(disc["fingerprint"]) == 64, "Discrepancy fingerprint must be a 64-char SHA-256 hex string"
        finally:
            harness.cleanup()
            assert harness.verify_baseline_balance_invariance(pre_snapshot) is True, (
                "Pre-existing account balance invariance violated post-cleanup!"
            )

    def test_tamper_simulation_detects_balance_deflation(self):
        """Verifies unauthorized direct SQL balance deflation is caught as a state discrepancy."""
        harness = TamperSimulationHarness()
        pre_snapshot = harness.capture_baseline_snapshot()
        initial_bal = Decimal("7500.0000")
        tamper_bal = Decimal("15.2500")

        try:
            acc_id = harness.provision_isolated_test_account(initial_balance=initial_bal)
            assert acc_id.startswith("ACC-SIM-")

            harness.execute_tamper(tampered_balance=tamper_bal)

            scan_res = harness.run_surveillance_detection()
            assert scan_res["detected"] is True, "Database surveillance failed to detect balance deflation!"
            disc = scan_res["discrepancy"]
            assert disc["record_id"] == acc_id
            assert Decimal(disc["expected_balance"]) == initial_bal
            assert Decimal(disc["actual_balance"]) == tamper_bal
        finally:
            harness.cleanup()
            assert harness.verify_baseline_balance_invariance(pre_snapshot) is True

    def test_tamper_simulation_guarantees_cleanup_on_exception(self):
        """Verifies that harness cleanup guarantees complete removal of test artifacts even if an error is raised."""
        harness = TamperSimulationHarness()
        pre_snapshot = harness.capture_baseline_snapshot()
        created_acc = None
        created_user = None

        try:
            created_acc = harness.provision_isolated_test_account(initial_balance=Decimal("2000.0000"))
            created_user = harness.created_user_id
            assert created_acc is not None
            assert created_user is not None
            # Simulate unexpected failure
            raise ValueError("Simulated unexpected test runner interruption")
        except ValueError as err:
            assert "Simulated unexpected" in str(err)
        finally:
            harness.cleanup()

        # Independently verify account and user are gone
        conn = harness.get_connection()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 FROM bank_accounts WHERE account_id = %s;", (created_acc,))
                assert cur.fetchone() is None, "Test account was not removed by cleanup!"
                cur.execute("SELECT 1 FROM users WHERE user_id = %s;", (created_user,))
                assert cur.fetchone() is None, "Test user was not removed by cleanup!"
        finally:
            conn.close()

        assert harness.verify_baseline_balance_invariance(pre_snapshot) is True

    def test_tamper_simulation_dry_run_leaves_database_untouched(self):
        """Verifies dry-run mode does not execute direct SQL mutations."""
        harness = TamperSimulationHarness(dry_run=True)
        pre_snapshot = harness.capture_baseline_snapshot()

        # In dry run, provision still creates in memory but execute_tamper doesn't touch DB
        harness.created_account_id = "ACC-SIM-DRYRUN"
        harness.execute_tamper(tampered_balance=Decimal("999999.00"))

        conn = harness.get_connection()
        try:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 FROM bank_accounts WHERE account_id = 'ACC-SIM-DRYRUN';")
                assert cur.fetchone() is None
        finally:
            conn.close()

        assert harness.verify_baseline_balance_invariance(pre_snapshot) is True

    def test_audit_log_least_privilege_tamper_resistance(self):
        """
        Validates that etp_app_user cannot DELETE, UPDATE, or TRUNCATE the audit_logs table,
        enforcing append-only tamper resistance at the database privilege level.
        """
        db_url = get_db_url()
        conn = psycopg2.connect(db_url)
        try:
            with conn.cursor() as cur:
                # 1. Attempt DELETE
                with pytest.raises(psycopg2.errors.InsufficientPrivilege):
                    cur.execute("DELETE FROM audit_logs WHERE 1=1;")
            conn.rollback()

            with conn.cursor() as cur:
                # 2. Attempt UPDATE
                with pytest.raises(psycopg2.errors.InsufficientPrivilege):
                    cur.execute("UPDATE audit_logs SET operation = 'TAMPERED';")
            conn.rollback()

            with conn.cursor() as cur:
                # 3. Attempt TRUNCATE
                with pytest.raises(psycopg2.errors.InsufficientPrivilege):
                    cur.execute("TRUNCATE TABLE audit_logs;")
            conn.rollback()
        finally:
            conn.close()

    def test_database_monitor_fingerprint_deterministic_and_unique(self):
        """Verifies discrepancy fingerprints are deterministic and differ on altered values."""
        fp1 = DatabaseMonitor.compute_fingerprint(
            "bank_accounts", "ACC1001", Decimal("5000.00"), Decimal("10000.00")
        )
        fp2 = DatabaseMonitor.compute_fingerprint(
            "bank_accounts", "ACC1001", Decimal("5000.00"), Decimal("10000.00")
        )
        fp3 = DatabaseMonitor.compute_fingerprint(
            "bank_accounts", "ACC1001", Decimal("5000.00"), Decimal("12000.00")
        )
        fp_diff_acc = DatabaseMonitor.compute_fingerprint(
            "bank_accounts", "ACC1002", Decimal("5000.00"), Decimal("10000.00")
        )

        assert fp1 == fp2, "Fingerprint must be deterministic for identical inputs"
        assert fp1 != fp3, "Altering actual balance must produce a different fingerprint"
        assert fp1 != fp_diff_acc, "Different account must produce a different fingerprint"
        assert len(fp1) == 64
