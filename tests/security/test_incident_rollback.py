"""
Security Regression Tests: Incident Remediation & One-Click State Rollback (Phase 17)
Verifies:
1. Reverting an incident restores database records to their authoritative snapshot atomically.
2. An immutable audit record is logged with operation SYSTEM_ROLLBACK_REMEDIATION.
3. Idempotent remediation enforcement (HTTP 409 on repeat invocation).
4. Error handling for non-existent incidents (HTTP 404) and corrupted snapshots (HTTP 400).
5. Post-remediation surveillance scan detects zero discrepancies.
6. Baseline balance invariance across 100% of pre-existing accounts.
"""

import sys
import os
import uuid
import pytest
from decimal import Decimal
import psycopg2
from psycopg2.extras import RealDictCursor
from fastapi.testclient import TestClient

root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)
scripts_dir = os.path.join(root_dir, "scripts")
if scripts_dir not in sys.path:
    sys.path.insert(0, scripts_dir)
fintech_dir = os.path.join(root_dir, "system_b_fintech")
if fintech_dir not in sys.path:
    sys.path.insert(0, fintech_dir)

from system_a_trust_core.app.main import app
from system_a_trust_core.app.services.alert_engine import alert_engine
from system_a_trust_core.app.services.redis_adapter import redis_client
from run_db_monitor import DatabaseMonitor
from app.config import get_db_url


@pytest.fixture(autouse=True)
def clean_cache():
    """Clears Redis cache and alert engine state between test runs."""
    redis_client.clear_cache()
    alert_engine._memory_incidents.clear()
    alert_engine._memory_fps.clear()
    yield
    redis_client.clear_cache()
    alert_engine._memory_incidents.clear()
    alert_engine._memory_fps.clear()


@pytest.fixture
def test_client():
    return TestClient(app)


def get_admin_connection():
    admin_url = os.getenv(
        "ADMIN_DB_URL",
        "dbname=etp_db user=etp_admin password=etp_admin_password host=localhost port=5433"
    )
    return psycopg2.connect(admin_url)


def capture_all_balances():
    """Captures an exact snapshot of all existing bank accounts and balances."""
    db_url = get_db_url()
    conn = psycopg2.connect(db_url)
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT account_id, balance FROM bank_accounts ORDER BY account_id ASC;")
            return {r["account_id"]: Decimal(str(r["balance"])) for r in cur.fetchall()}
    finally:
        conn.close()


class TestIncidentRollbackWorkstream17:
    """Phase 17: Automated Incident Remediation & One-Click State Rollback."""

    def test_revert_non_existent_incident_returns_404(self, test_client):
        """Verify calling /api/v1/incidents/invalid-uuid/revert returns HTTP 404."""
        resp = test_client.post("/api/v1/incidents/invalid-uuid/revert")
        assert resp.status_code == 404
        assert "not found" in resp.json()["detail"].lower()

    def test_revert_incident_missing_trusted_state_returns_400(self, test_client):
        """Verify calling revert on an incident with invalid/empty trusted state returns HTTP 400."""
        # Manually inject an incident without expected_state into alert_engine
        raw_inc = {
            "incident_id": "INC-TEST-NOSTATE",
            "fingerprint": "a" * 64,
            "timestamp": "2026-10-27T12:00:00Z",
            "table": "bank_accounts",
            "record_id": "ACC-TEST",
            "expected_state": None,
            "current_state": {"balance": "100.00"},
            "severity": "CRITICAL",
            "status": "OPEN"
        }
        alert_engine._memory_incidents["INC-TEST-NOSTATE"] = raw_inc

        resp = test_client.post("/api/v1/incidents/INC-TEST-NOSTATE/revert")
        assert resp.status_code == 400
        assert "trusted state" in resp.json()["detail"].lower()

    def test_revert_idempotent_remediation_conflict_409(self, test_client):
        """Verify that attempting to revert an already resolved/reverted incident returns HTTP 409."""
        raw_inc = {
            "incident_id": "INC-TEST-RESOLVED",
            "fingerprint": "b" * 64,
            "timestamp": "2026-10-27T12:00:00Z",
            "table": "bank_accounts",
            "record_id": "ACC-TEST",
            "expected_state": {"balance": "5000.0000"},
            "current_state": {"balance": "9999.0000"},
            "severity": "CRITICAL",
            "status": "RESOLVED"
        }
        alert_engine._memory_incidents["INC-TEST-RESOLVED"] = raw_inc

        resp = test_client.post("/api/v1/incidents/INC-TEST-RESOLVED/revert")
        assert resp.status_code == 409
        assert "already been remediated" in resp.json()["detail"].lower()

    def test_end_to_end_tamper_detect_revert_loop_and_invariance(self, test_client):
        """
        Complete End-to-End Incident Remediation Lifecycle:
        1. Capture initial database baseline snapshot.
        2. Provision temporary synthetic account (ACC-ROLLBACK-TEST) with $5,000.00.
        3. Record authoritative baseline audit log.
        4. Tamper with account balance directly via SQL to $999,999.00.
        5. Run surveillance scan via DatabaseMonitor.
        6. Assert incident appears in System A with status == 'OPEN'.
        7. Execute remediation via POST /api/v1/incidents/{incident_id}/revert.
        8. Assert in raw PostgreSQL:
           - bank_accounts.balance is restored exactly to $5,000.00.
           - audit_logs record exists with operation SYSTEM_ROLLBACK_REMEDIATION.
        9. Re-run DatabaseMonitor scan: Assert zero discrepancies raised.
        10. Assert idempotency: Second revert call returns HTTP 409.
        11. Clean up test account & audit logs.
        12. Prove 100% baseline balance invariance across pre-existing accounts.
        """
        pre_snapshot = capture_all_balances()
        test_acc_id = "ACC-ROLLBACK-TEST"
        test_username = f"sim_user_{uuid.uuid4().hex[:6]}"
        initial_balance = Decimal("5000.0000")
        tampered_balance = Decimal("999999.0000")
        created_user_id = None
        db_url = get_db_url()

        # Step 1: Pre-cleanup any lingering artifacts
        admin_conn = get_admin_connection()
        try:
            with admin_conn.cursor() as cur:
                cur.execute("DELETE FROM bank_accounts WHERE account_id = %s;", (test_acc_id,))
                cur.execute("DELETE FROM audit_logs WHERE target_record_id = %s;", (test_acc_id,))
            admin_conn.commit()
        finally:
            admin_conn.close()

        conn = psycopg2.connect(db_url)
        try:
            # Step 2: Provision synthetic test user and bank account
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO users (username, password_hash, role_id, status)
                    VALUES (%s, 'rollback_test_hash', 'R1', 'ACTIVE')
                    RETURNING user_id;
                    """,
                    (test_username,)
                )
                created_user_id = str(cur.fetchone()[0])

                cur.execute(
                    """
                    INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance, status)
                    VALUES (%s, %s, 'SAVINGS', 'Rollback TrustBank', 'TRST0009999', %s, 'ACTIVE');
                    """,
                    (test_acc_id, created_user_id, initial_balance)
                )

                # Step 3: Record authoritative baseline audit log entry
                init_log_id = str(uuid.uuid4())
                cur.execute(
                    """
                    INSERT INTO audit_logs (
                        log_id, user_id, operation, target_table, target_record_id,
                        old_value, new_value, ip_address, timestamp
                    ) VALUES (%s, %s, 'INSERT', 'bank_accounts', %s, NULL, %s, '127.0.0.1', NOW());
                    """,
                    (
                        init_log_id,
                        created_user_id,
                        test_acc_id,
                        psycopg2.extras.Json({"account_id": test_acc_id, "balance": str(initial_balance)})
                    )
                )
            conn.commit()

            # Step 4: Simulate out-of-band direct SQL tampering
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE bank_accounts SET balance = %s WHERE account_id = %s;",
                    (tampered_balance, test_acc_id)
                )
            conn.commit()

            # Verify balance is currently corrupted in DB
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT balance FROM bank_accounts WHERE account_id = %s;", (test_acc_id,))
                row = cur.fetchone()
                assert Decimal(str(row["balance"])) == tampered_balance

            # Step 5: Run surveillance scan via DatabaseMonitor
            monitor = DatabaseMonitor(conn_str=db_url, client=test_client)
            discrepancies = monitor.run_single_scan()
            matched_disc = [d for d in discrepancies if d["record_id"] == test_acc_id]
            assert len(matched_disc) >= 1, "DatabaseMonitor must detect tampered account balance."

            # Step 6: Assert incident appears in System A with status == 'OPEN'
            inc_resp = test_client.get("/api/v1/incidents")
            assert inc_resp.status_code == 200
            incidents = inc_resp.json()
            test_incident = next((i for i in incidents if i["record_id"] == test_acc_id), None)
            assert test_incident is not None, "Incident must be registered in System A."
            assert test_incident["status"] == "OPEN"
            incident_id = test_incident["incident_id"]

            # Step 7: Call POST /api/v1/incidents/{incident_id}/revert
            revert_resp = test_client.post(f"/api/v1/incidents/{incident_id}/revert")
            assert revert_resp.status_code == 200, f"Revert endpoint failed: {revert_resp.text}"
            revert_data = revert_resp.json()
            assert revert_data["status"] == "success"
            assert revert_data["incident_id"] == incident_id
            assert revert_data["reverted_record"] == test_acc_id
            assert Decimal(str(revert_data["restored_state"]["balance"])) == initial_balance

            # Step 8: Assert PostgreSQL raw database state
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                # 8a: Bank account balance is restored exactly to initial balance
                cur.execute("SELECT balance FROM bank_accounts WHERE account_id = %s;", (test_acc_id,))
                restored_row = cur.fetchone()
                assert restored_row is not None
                assert Decimal(str(restored_row["balance"])) == initial_balance

                # 8b: New immutable audit record exists with SYSTEM_ROLLBACK_REMEDIATION
                cur.execute(
                    """
                    SELECT * FROM audit_logs
                    WHERE target_record_id = %s
                      AND operation = 'SYSTEM_ROLLBACK_REMEDIATION'
                    ORDER BY timestamp DESC
                    LIMIT 1;
                    """,
                    (test_acc_id,)
                )
                audit_row = cur.fetchone()
                assert audit_row is not None, "Audit record for SYSTEM_ROLLBACK_REMEDIATION must be present."
                assert audit_row["session_id"] == "SYSTEM_SOC_REMEDIATION"
                assert audit_row["target_table"] == "bank_accounts"
                assert Decimal(str(audit_row["new_value"]["balance"])) == initial_balance
                assert Decimal(str(audit_row["old_value"]["balance"])) == tampered_balance

            # Step 9: Re-run surveillance scan -> Assert zero new tampering incidents
            post_revert_disc = monitor.run_single_scan()
            matched_post = [d for d in post_revert_disc if d["record_id"] == test_acc_id]
            assert len(matched_post) == 0, "No discrepancies should be reported after successful remediation."

            # Step 10: Test Idempotent Remediation (Calling revert again returns 409)
            repeat_resp = test_client.post(f"/api/v1/incidents/{incident_id}/revert")
            assert repeat_resp.status_code == 409, "Second revert call must return HTTP 409 Conflict."

        finally:
            conn.close()

            # Step 11: Cleanup synthetic test data with admin connection
            adm_conn = get_admin_connection()
            try:
                with adm_conn.cursor() as cur:
                    cur.execute("DELETE FROM bank_accounts WHERE account_id = %s;", (test_acc_id,))
                    if created_user_id:
                        cur.execute("DELETE FROM users WHERE user_id = %s;", (created_user_id,))
                    cur.execute("DELETE FROM audit_logs WHERE target_record_id = %s;", (test_acc_id,))
                adm_conn.commit()
            finally:
                adm_conn.close()

        # Step 12: Baseline Invariance Check
        post_snapshot = capture_all_balances()
        assert pre_snapshot == post_snapshot, "100% of pre-existing accounts must maintain identical balances!"

