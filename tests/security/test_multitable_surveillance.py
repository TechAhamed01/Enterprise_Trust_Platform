"""
Security Regression Tests: Multi-Table & Full-Schema Surveillance Engine (Phase 18)
Verifies:
1. Wallet Balance Tamper Detection (UPDATE_TAMPER on wallets table).
2. User Security State Tamper Detection (UPDATE_TAMPER on users table).
3. Ghost / Unsigned Insertion Detection (UNAUTHORIZED_INSERT on transactions table).
4. Out-of-band Row Deletion Detection (DELETE_TAMPER on wallets table).
5. Multi-Table Remediation Loop (Atomic rollback and recovery across non-account tables).
6. Surveillance Timing & Telemetry (Enforcement of <= 5.0s scan SLA over full schema).
7. 100% Baseline Invariance across pre-existing accounts, wallets, and users.
"""

import sys
import os
import uuid
import time
import pytest
from decimal import Decimal
import psycopg2
from psycopg2.extras import RealDictCursor, Json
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
def clean_surveillance_state():
    """Cleans in-memory caches and incident states between test runs."""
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


def capture_multitable_snapshot():
    """Captures exact snapshots of pre-existing accounts, wallets, and users for invariance checking."""
    db_url = get_db_url()
    conn = psycopg2.connect(db_url)
    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT account_id, balance FROM bank_accounts ORDER BY account_id ASC;")
            accounts = {r["account_id"]: Decimal(str(r["balance"])) for r in cur.fetchall()}

            cur.execute("SELECT wallet_id, balance FROM wallets ORDER BY wallet_id ASC;")
            wallets = {r["wallet_id"]: Decimal(str(r["balance"])) for r in cur.fetchall()}

            cur.execute("SELECT user_id, username, status FROM users ORDER BY user_id ASC;")
            users = {str(r["user_id"]): (r["username"], r["status"]) for r in cur.fetchall()}

            return {"accounts": accounts, "wallets": wallets, "users": users}
    finally:
        conn.close()


class TestMultiTableSurveillanceWorkstream18:
    """Phase 18: Multi-Table & Full-Schema Surveillance Engine."""

    def test_wallet_balance_tamper_detection(self, test_client):
        """
        Verify that out-of-band direct SQL tampering of a wallet balance
        is detected as an UPDATE_TAMPER incident on the 'wallets' table.
        """
        db_url = get_db_url()
        admin_conn = get_admin_connection()
        suffix = uuid.uuid4().hex[:8].upper()
        wallet_id = f"WAL-SIM-{suffix}"
        user_id = str(uuid.uuid4())
        initial_balance = Decimal("250.0000")
        tampered_balance = Decimal("9999.0000")

        try:
            with admin_conn.cursor() as cur:
                # 1. Provision user & wallet with legitimate audit baseline
                cur.execute(
                    "INSERT INTO users (user_id, username, password_hash, role_id, status) VALUES (%s, %s, 'hash', 'R1', 'ACTIVE');",
                    (user_id, f"wuser_{suffix.lower()}")
                )
                cur.execute(
                    "INSERT INTO wallets (wallet_id, user_id, balance, status) VALUES (%s, %s, %s, 'ACTIVE');",
                    (wallet_id, user_id, initial_balance)
                )
                cur.execute(
                    """
                    INSERT INTO audit_logs (log_id, user_id, operation, target_table, target_record_id, old_value, new_value, ip_address, timestamp)
                    VALUES (%s, %s, 'INSERT', 'wallets', %s, NULL, %s, '127.0.0.1', NOW());
                    """,
                    (str(uuid.uuid4()), user_id, wallet_id, Json({"wallet_id": wallet_id, "balance": str(initial_balance), "status": "ACTIVE"}))
                )
            admin_conn.commit()

            # 2. Execute rogue direct SQL tampering
            with admin_conn.cursor() as cur:
                cur.execute("UPDATE wallets SET balance = %s WHERE wallet_id = %s;", (tampered_balance, wallet_id))
            admin_conn.commit()

            # 3. Run surveillance scan
            monitor = DatabaseMonitor(conn_str=db_url, client=test_client)
            discrepancies = monitor.run_single_scan()

            matched = [d for d in discrepancies if d["table"] == "wallets" and d["record_id"] == wallet_id]
            assert len(matched) == 1, "Surveillance monitor must detect tampered wallet balance."
            disc = matched[0]
            assert disc["incident_type"] == "UPDATE_TAMPER"
            assert Decimal(disc["expected_state"]["balance"]) == initial_balance
            assert Decimal(disc["current_state"]["balance"]) == tampered_balance
            assert len(disc["fingerprint"]) == 64

        finally:
            with admin_conn.cursor() as cur:
                cur.execute("DELETE FROM wallets WHERE wallet_id = %s;", (wallet_id,))
                cur.execute("DELETE FROM users WHERE user_id = %s;", (user_id,))
                cur.execute("DELETE FROM audit_logs WHERE target_record_id = %s;", (wallet_id,))
            admin_conn.commit()
            admin_conn.close()

    def test_user_status_tamper_detection(self, test_client):
        """
        Verify that out-of-band direct SQL modification of user status
        (e.g., rogue DBA silently suspending an active user) is detected on 'users'.
        """
        db_url = get_db_url()
        admin_conn = get_admin_connection()
        suffix = uuid.uuid4().hex[:8].upper()
        user_id = str(uuid.uuid4())
        username = f"usr_sim_{suffix.lower()}"

        try:
            with admin_conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO users (user_id, username, password_hash, role_id, status) VALUES (%s, %s, 'hash', 'R1', 'ACTIVE');",
                    (user_id, username)
                )
                cur.execute(
                    """
                    INSERT INTO audit_logs (log_id, user_id, operation, target_table, target_record_id, old_value, new_value, ip_address, timestamp)
                    VALUES (%s, %s, 'INSERT', 'users', %s, NULL, %s, '127.0.0.1', NOW());
                    """,
                    (str(uuid.uuid4()), user_id, user_id, Json({"username": username, "status": "ACTIVE"}))
                )
            admin_conn.commit()

            # Rogue tamper: alter status to SUSPENDED via raw SQL
            with admin_conn.cursor() as cur:
                cur.execute("UPDATE users SET status = 'SUSPENDED' WHERE user_id = %s;", (user_id,))
            admin_conn.commit()

            # Run surveillance scan
            monitor = DatabaseMonitor(conn_str=db_url, client=test_client)
            discrepancies = monitor.run_single_scan()

            matched = [d for d in discrepancies if d["table"] == "users" and d["record_id"] == user_id]
            assert len(matched) == 1, "Surveillance monitor must detect tampered user status."
            disc = matched[0]
            assert disc["incident_type"] == "UPDATE_TAMPER"
            assert disc["expected_state"]["status"].upper() == "ACTIVE"
            assert disc["current_state"]["status"].upper() == "SUSPENDED"

        finally:
            with admin_conn.cursor() as cur:
                cur.execute("DELETE FROM users WHERE user_id = %s;", (user_id,))
                cur.execute("DELETE FROM audit_logs WHERE target_record_id = %s;", (user_id,))
            admin_conn.commit()
            admin_conn.close()

    def test_ghost_transaction_insertion_detection(self, test_client):
        """
        Verify that an un-audited transaction row inserted directly into 'transactions'
        via raw SQL without an audit entry is detected as an UNAUTHORIZED_INSERT incident.
        """
        db_url = get_db_url()
        admin_conn = get_admin_connection()
        tx_id = f"TX-GHOST-{uuid.uuid4().hex[:12].upper()}"

        try:
            # 1. Fetch valid sender account
            with admin_conn.cursor() as cur:
                cur.execute("SELECT account_id FROM bank_accounts LIMIT 1;")
                sender_acc = cur.fetchone()[0]

                # 2. Insert ghost transaction WITHOUT any audit log entry
                cur.execute(
                    """
                    INSERT INTO transactions (transaction_id, sender_account_id, receiver_account_id, amount, transaction_type, status)
                    VALUES (%s, %s, 'ACC2045', 50000.0000, 'TRANSFER', 'COMPLETED');
                    """,
                    (tx_id, sender_acc)
                )
            admin_conn.commit()

            # 3. Run surveillance scan
            monitor = DatabaseMonitor(conn_str=db_url, client=test_client)
            discrepancies = monitor.run_single_scan()

            matched = [d for d in discrepancies if d["table"] == "transactions" and d["record_id"] == tx_id]
            assert len(matched) == 1, "Ghost transaction must be detected by surveillance."
            disc = matched[0]
            assert disc["incident_type"] == "UNAUTHORIZED_INSERT"
            assert disc["expected_state"] == {}
            assert Decimal(disc["current_state"]["amount"]) == Decimal("50000.0000")

        finally:
            with admin_conn.cursor() as cur:
                cur.execute("DELETE FROM transactions WHERE transaction_id = %s;", (tx_id,))
            admin_conn.commit()
            admin_conn.close()

    def test_record_deletion_tamper_detection(self, test_client):
        """
        Verify that deleting a row from raw database (wallets) whose creation was
        authoritatively recorded in audit_logs is detected as a DELETE_TAMPER incident.
        """
        db_url = get_db_url()
        admin_conn = get_admin_connection()
        suffix = uuid.uuid4().hex[:8].upper()
        wallet_id = f"WAL-DEL-{suffix}"
        user_id = str(uuid.uuid4())
        initial_balance = Decimal("750.0000")

        try:
            with admin_conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO users (user_id, username, password_hash, role_id, status) VALUES (%s, %s, 'hash', 'R1', 'ACTIVE');",
                    (user_id, f"deluser_{suffix.lower()}")
                )
                cur.execute(
                    "INSERT INTO wallets (wallet_id, user_id, balance, status) VALUES (%s, %s, %s, 'ACTIVE');",
                    (wallet_id, user_id, initial_balance)
                )
                cur.execute(
                    """
                    INSERT INTO audit_logs (log_id, user_id, operation, target_table, target_record_id, old_value, new_value, ip_address, timestamp)
                    VALUES (%s, %s, 'INSERT', 'wallets', %s, NULL, %s, '127.0.0.1', NOW());
                    """,
                    (str(uuid.uuid4()), user_id, wallet_id, Json({"wallet_id": wallet_id, "user_id": user_id, "balance": str(initial_balance), "status": "ACTIVE"}))
                )
            admin_conn.commit()

            # Execute unauthorized raw SQL deletion
            with admin_conn.cursor() as cur:
                cur.execute("DELETE FROM wallets WHERE wallet_id = %s;", (wallet_id,))
            admin_conn.commit()

            # Run surveillance scan
            monitor = DatabaseMonitor(conn_str=db_url, client=test_client)
            discrepancies = monitor.run_single_scan()

            matched = [d for d in discrepancies if d["table"] == "wallets" and d["record_id"] == wallet_id]
            assert len(matched) == 1, "Unauthorized row deletion must be detected by surveillance."
            disc = matched[0]
            assert disc["incident_type"] == "DELETE_TAMPER"
            assert Decimal(disc["expected_state"]["balance"]) == initial_balance
            assert disc["current_state"] == {"status": "DELETED"}

        finally:
            with admin_conn.cursor() as cur:
                cur.execute("DELETE FROM wallets WHERE wallet_id = %s;", (wallet_id,))
                cur.execute("DELETE FROM users WHERE user_id = %s;", (user_id,))
                cur.execute("DELETE FROM audit_logs WHERE target_record_id = %s;", (wallet_id,))
            admin_conn.commit()
            admin_conn.close()

    def test_multitable_remediation_loop(self, test_client):
        """
        Verify end-to-end multi-table remediation:
        1. Tamper with a non-account table (wallets).
        2. Detect via DatabaseMonitor scan.
        3. Revert via POST /api/v1/incidents/{incident_id}/revert.
        4. Assert raw PostgreSQL restoration and audit log persistence.
        5. Assert clean follow-up surveillance scan.
        """
        db_url = get_db_url()
        admin_conn = get_admin_connection()
        suffix = uuid.uuid4().hex[:8].upper()
        wallet_id = f"WAL-REV-{suffix}"
        user_id = str(uuid.uuid4())
        initial_balance = Decimal("300.0000")
        tampered_balance = Decimal("8888.0000")

        try:
            with admin_conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO users (user_id, username, password_hash, role_id, status) VALUES (%s, %s, 'hash', 'R1', 'ACTIVE');",
                    (user_id, f"revuser_{suffix.lower()}")
                )
                cur.execute(
                    "INSERT INTO wallets (wallet_id, user_id, balance, status) VALUES (%s, %s, %s, 'ACTIVE');",
                    (wallet_id, user_id, initial_balance)
                )
                cur.execute(
                    """
                    INSERT INTO audit_logs (log_id, user_id, operation, target_table, target_record_id, old_value, new_value, ip_address, timestamp)
                    VALUES (%s, %s, 'INSERT', 'wallets', %s, NULL, %s, '127.0.0.1', NOW());
                    """,
                    (str(uuid.uuid4()), user_id, wallet_id, Json({"wallet_id": wallet_id, "user_id": user_id, "balance": str(initial_balance), "status": "ACTIVE"}))
                )
            admin_conn.commit()

            # Tamper with wallet balance
            with admin_conn.cursor() as cur:
                cur.execute("UPDATE wallets SET balance = %s WHERE wallet_id = %s;", (tampered_balance, wallet_id))
            admin_conn.commit()

            # Surveillance scan -> register incident
            monitor = DatabaseMonitor(conn_str=db_url, client=test_client)
            disc_list = monitor.run_single_scan()
            matched = [d for d in disc_list if d["table"] == "wallets" and d["record_id"] == wallet_id]
            assert len(matched) == 1

            # Fetch incident from System A
            resp = test_client.get("/api/v1/incidents")
            incidents = resp.json()
            inc = next((i for i in incidents if i["table"] == "wallets" and i["record_id"] == wallet_id), None)
            assert inc is not None, "Incident must be registered in System A."
            incident_id = inc["incident_id"]

            # Execute administrative rollback
            revert_resp = test_client.post(f"/api/v1/incidents/{incident_id}/revert")
            assert revert_resp.status_code == 200
            revert_data = revert_resp.json()
            assert revert_data["status"] == "success"
            assert Decimal(revert_data["restored_state"]["balance"]) == initial_balance

            # Assert raw DB state restored
            with admin_conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT balance, status FROM wallets WHERE wallet_id = %s;", (wallet_id,))
                row = cur.fetchone()
                assert Decimal(str(row["balance"])) == initial_balance

                cur.execute(
                    """
                    SELECT operation, session_id, new_value FROM audit_logs
                    WHERE target_table = 'wallets' AND target_record_id = %s
                      AND operation = 'SYSTEM_ROLLBACK_REMEDIATION'
                    ORDER BY timestamp DESC LIMIT 1;
                    """,
                    (wallet_id,)
                )
                audit_entry = cur.fetchone()
                assert audit_entry is not None
                assert audit_entry["session_id"] == "SYSTEM_SOC_REMEDIATION"
                assert Decimal(str(audit_entry["new_value"]["balance"])) == initial_balance

            # Clean follow-up scan: 0 discrepancies for this wallet
            post_disc = monitor.run_single_scan()
            assert len([d for d in post_disc if d["table"] == "wallets" and d["record_id"] == wallet_id]) == 0

        finally:
            with admin_conn.cursor() as cur:
                cur.execute("DELETE FROM wallets WHERE wallet_id = %s;", (wallet_id,))
                cur.execute("DELETE FROM users WHERE user_id = %s;", (user_id,))
                cur.execute("DELETE FROM audit_logs WHERE target_record_id = %s;", (wallet_id,))
            admin_conn.commit()
            admin_conn.close()

    def test_surveillance_timing_and_sla_assertion(self, test_client):
        """
        Explicitly asserts that full multi-table surveillance scan completes
        well within the 5.0-second SLA limit (Tracked Limitation #2 eliminated).
        """
        monitor = DatabaseMonitor(conn_str=get_db_url(), client=test_client)
        monitor.run_single_scan()

        # Telemetry assertions
        assert monitor.scan_duration <= 5.0, (
            f"Multi-table surveillance scan exceeded 5.0s budget: {monitor.scan_duration:.4f}s"
        )
        assert monitor.scan_duration_ms < 5000.0
        assert monitor.tables_scanned == 4
        assert monitor.records_scanned > 0
        assert "scan_duration_ms" in monitor.last_scan_telemetry
        assert monitor.last_scan_telemetry["tables_scanned"] == 4

    def test_baseline_invariance_proof(self, test_client):
        """
        Validates that 100% of pre-existing baseline accounts, wallets, and users
        maintain identical balances and states before and after all surveillance actions.
        """
        pre_snap = capture_multitable_snapshot()

        # Run full multi-table scan
        monitor = DatabaseMonitor(conn_str=get_db_url(), client=test_client)
        monitor.run_single_scan()

        post_snap = capture_multitable_snapshot()

        # Invariance checks
        assert pre_snap["accounts"] == post_snap["accounts"], "Baseline bank_accounts balances violated!"
        assert pre_snap["wallets"] == post_snap["wallets"], "Baseline wallets balances violated!"
        assert pre_snap["users"] == post_snap["users"], "Baseline users state violated!"

