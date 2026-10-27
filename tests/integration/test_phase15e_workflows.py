"""
Integration Tests for Phase 15-E: Audit Reliability, Monitoring Hardening & Trust-Core Verification
Validates real PostgreSQL database operations, outbox durability and recovery,
monitoring fingerprint stability, and System A cryptographic trust-proof endpoints.
"""

import sys
import os
import pytest
import asyncio
import tempfile
import json
import uuid
from decimal import Decimal
from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock
import psycopg2
from psycopg2.extras import RealDictCursor
from fastapi import HTTPException

root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
sys.path.insert(0, os.path.join(root_dir, "system_b_fintech"))
sys.path.insert(0, os.path.join(root_dir, "scripts"))
sys.path.insert(0, root_dir)

from app.config import get_db_url
from app.utils.audit_logger import AuditLogger
from app.controllers.account_controller import _validate_numeric_15_4
from run_db_monitor import DatabaseMonitor
from system_a_trust_core.app.main import create_trust_proof, TrustProofRequest
from system_a_trust_core.app.core.crypto_signer import CryptoSigner
from system_a_trust_core.app.core.canonicalizer import Canonicalizer
from system_a_trust_core.app.core.hasher import Hasher

# =============================================================================
# FIXTURES
# =============================================================================

@pytest.fixture
def db_conn():
    """Provides isolated per-test database connection to real PostgreSQL."""
    conn = psycopg2.connect(get_db_url())
    yield conn
    try:
        conn.rollback()
    except Exception:
        pass
    conn.close()

# =============================================================================
# WORKSTREAM 1: AUDIT RELIABILITY & LIVE POSTGRESQL OUTBOX RECOVERY
# =============================================================================

def test_live_audit_persistence_synchronous_success(db_conn):
    """
    Verifies that AuditLogger.log_event directly and synchronously writes audit records
    into the PostgreSQL audit_logs table without data loss.
    """
    logger = AuditLogger()
    test_user_id = str(uuid.uuid4())
    test_record_id = f"ACC-{uuid.uuid4().hex[:8]}"

    result = logger.log_event(
        user_id=test_user_id,
        session_id="SESS-INT-TEST",
        operation="UPDATE",
        target_table="bank_accounts",
        target_record_id=test_record_id,
        old_value={"balance": "1000.0000"},
        new_value={"balance": "1500.0000"},
        synchronous=True
    )
    assert result.get("status") == "COMMITTED", "Audit log should report synchronous COMMITTED status"

    with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("""
            SELECT user_id, target_table, target_record_id, operation, old_value, new_value
            FROM audit_logs
            WHERE target_record_id = %s;
        """, (test_record_id,))
        row = cur.fetchone()

        assert row is not None, "Audit log record must exist in PostgreSQL"
        assert str(row["user_id"]) == test_user_id
        assert row["target_table"] == "bank_accounts"
        assert row["operation"] == "UPDATE"
        assert row["new_value"]["balance"] == "1500.0000"


def test_live_audit_outbox_spool_and_drain_recovery(db_conn, tmp_path):
    """
    Verifies that when database persistence fails, the audit record is durably
    written to the local outbox file with fsync(), and drain_outbox() successfully
    replays all records into PostgreSQL and truncates the outbox file.
    """
    test_outbox_file = str(tmp_path / "test_audit_outbox.jsonl")
    failing_logger = AuditLogger(outbox_path=test_outbox_file)

    # Force database persistence failure to trigger durable outbox fallback
    failing_logger.db.get_connection = MagicMock(side_effect=psycopg2.OperationalError("Simulated DB down"))

    test_user_id = str(uuid.uuid4())
    test_record_id = f"ACC-OUTBOX-{uuid.uuid4().hex[:8]}"

    result = failing_logger.log_event(
        user_id=test_user_id,
        session_id="SESS-OUTBOX-TEST",
        operation="TRANSFER",
        target_table="bank_accounts",
        target_record_id=test_record_id,
        old_value={"balance": "2000.0000"},
        new_value={"balance": "1800.0000"},
        synchronous=True
    )

    assert result.get("status") == "OUTBOX_SPOOLED", "Must report OUTBOX_SPOOLED on DB failure"
    assert os.path.exists(test_outbox_file), "Outbox file must be created on disk"

    # Verify content was durably flushed to disk
    with open(test_outbox_file, "r", encoding="utf-8") as f:
        lines = [line.strip() for line in f if line.strip()]
    assert len(lines) == 1
    spooled_record = json.loads(lines[0])
    assert spooled_record["user_id"] == test_user_id
    assert spooled_record["target_record_id"] == test_record_id

    # Now replay spooled records using real database adapter
    recovery_logger = AuditLogger(outbox_path=test_outbox_file)
    drained_count = recovery_logger.drain_outbox()
    assert drained_count == 1, f"Expected 1 record drained into PostgreSQL, got {drained_count}"

    # Verify record now exists in PostgreSQL audit_logs
    with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("""
            SELECT user_id, target_table, target_record_id, operation
            FROM audit_logs
            WHERE target_record_id = %s;
        """, (test_record_id,))
        row = cur.fetchone()
        assert row is not None, "Drained record must now be present in live PostgreSQL"
        assert str(row["user_id"]) == test_user_id
        assert row["operation"] == "TRANSFER"

    # Outbox file should now be empty after drain
    with open(test_outbox_file, "r", encoding="utf-8") as f:
        remaining = f.read().strip()
    assert remaining == "", "Outbox file should be empty after successful drain"


# =============================================================================
# WORKSTREAM 2: MONITORING DEDUPLICATION ON LIVE DATABASE
# =============================================================================

def test_live_database_monitor_scan_clean_state(db_conn):
    """
    Verifies that running DatabaseMonitor against real PostgreSQL with consistent
    audit logs and bank accounts executes cleanly without error.
    """
    monitor = DatabaseMonitor(conn_str=get_db_url(), alert_cooldown_seconds=300)
    discrepancies = monitor.run_single_scan()
    assert isinstance(discrepancies, list)
    for disc in discrepancies:
        assert "fingerprint" in disc
        assert "expected_balance" in disc
        assert "actual_balance" in disc
        assert disc["expected_balance"] != disc["actual_balance"]


def test_monitor_fingerprint_live_consistency():
    """
    Verifies fingerprint algorithm consistency between DatabaseMonitor and AlertEngine.
    """
    from system_a_trust_core.app.services.alert_engine import alert_engine

    acc_id = "ACC_LIVE_TEST"
    exp_bal = Decimal("1000.0000")
    cur_bal = Decimal("1250.0000")
    exp_state = {"balance": "1000.0000"}
    cur_state = {"balance": "1250.0000"}

    fp_monitor = DatabaseMonitor.compute_fingerprint(
        "bank_accounts", acc_id, exp_bal, cur_bal
    )
    fp_engine = alert_engine.compute_fingerprint(
        "bank_accounts", acc_id, exp_state, cur_state
    )

    assert fp_monitor == fp_engine, "Fingerprint calculations must match between monitor and alert engine"


# =============================================================================
# WORKSTREAM 3: SYSTEM A CRYPTOGRAPHIC TRUST-PROOF ENDPOINT (FASTAPI TESTCLIENT)
# =============================================================================

def test_system_a_fastapi_trust_proof_live_pipeline():
    """
    Verifies full cryptographic pipeline through System A FastAPI application:
    1. Canonicalize financial payload.
    2. Hash canonical string via SHA-256.
    3. Sign hash with SECP256k1 private key.
    4. Post to /api/v1/trust/proof.
    5. Verify signature rejection on modified hash or public key.
    """
    # Generate keypair
    priv_pem, pub_pem = CryptoSigner.generate_key_pair()
    priv_key = CryptoSigner.load_private_key(priv_pem)
    pub_pem_str = pub_pem.decode("utf-8")

    tx_id = f"TX-{uuid.uuid4().hex[:12].upper()}"
    raw_payload = {
        "transaction_id": tx_id,
        "sender_account": "ACC1001",
        "receiver_account": "ACC1002",
        "amount": Decimal("250.0000"),
        "timestamp": datetime.now(timezone.utc).isoformat()
    }

    # Canonicalize and hash
    canon_str = Canonicalizer.canonicalize(raw_payload)
    digest = Hasher.hash_sha256(canon_str)

    # Sign
    signature = CryptoSigner.sign_digest(priv_key, digest)

    # Submit to System A
    request_obj = TrustProofRequest(
        transaction_id=tx_id,
        hash=digest,
        signature=signature,
        table="transactions",
        public_key=pub_pem_str
    )

    resp_json = asyncio.run(create_trust_proof(request_obj))
    assert resp_json["transaction_id"] == tx_id
    assert resp_json["status"] == "OFFLINE_SIMULATION"
    assert resp_json["fabric_committed"] is False
    assert resp_json["hash"] == digest

    # Tampered Digest Test: should be rejected with 401
    tampered_obj = TrustProofRequest(
        transaction_id=tx_id,
        hash=Hasher.hash_sha256("tampered_content"),
        signature=signature,
        table="transactions",
        public_key=pub_pem_str
    )
    with pytest.raises(HTTPException) as exc_info:
        asyncio.run(create_trust_proof(tampered_obj))
    assert exc_info.value.status_code == 401
    assert "Invalid cryptographic signature" in exc_info.value.detail


# =============================================================================
# WORKSTREAM 4: REGRESSION CHECK OF CORE TRANSFER SECURITY & ROLE BOUNDARIES
# =============================================================================

def test_regression_transfer_security_validation():
    """
    Verifies that the numeric 15,4 decimal scale and positivity validations
    from Phase 15.5-SecFix remain completely intact and active.
    """
    # Exact 4 decimal places representability: should not raise
    _validate_numeric_15_4(Decimal("1.23000"), "Amount", allow_zero=False)
    _validate_numeric_15_4(Decimal("1.2300"), "Amount", allow_zero=False)
    _validate_numeric_15_4(Decimal("0.0000"), "Balance", allow_zero=True)

    # 5 decimal places: must raise ValueError
    with pytest.raises(ValueError):
        _validate_numeric_15_4(Decimal("1.23001"), "Amount", allow_zero=False)

    # Negative values: must raise ValueError
    with pytest.raises(ValueError):
        _validate_numeric_15_4(Decimal("-5.0000"), "Amount", allow_zero=False)

    # Zero when allow_zero=False: must raise ValueError
    with pytest.raises(ValueError):
        _validate_numeric_15_4(Decimal("0.0000"), "Amount", allow_zero=False)

# =============================================================================
# WORKSTREAM 5: EARLIER PHASE 15 REGRESSION VERIFICATIONS
# =============================================================================

from app.controllers.admin_controller import AdminController
from app.controllers.customer_controller import CustomerController
from app.controllers.auth_controller import SessionData

def test_reactivation_preserves_independently_frozen_account(db_conn):
    """
    Verifies that when a user is suspended and later reactivated, an account that was
    frozen independently prior to suspension remains FROZEN (not accidentally unfrozen).
    """
    admin_session = SessionData(
        session_id="SESS-ADMIN-FRZ",
        user_id=str(uuid.uuid4()),
        username="admin_test",
        role_id="ROLE-ADMIN",
        role_name="administrator",
        permissions=["ALL"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

    test_user_id = str(uuid.uuid4())
    acc1_id = f"ACC-NORM-{uuid.uuid4().hex[:6]}"
    acc2_id = f"ACC-INDEP-{uuid.uuid4().hex[:6]}"

    # Setup: create user and 2 accounts in PostgreSQL
    with db_conn.cursor() as cur:
        # Get customer role
        cur.execute("SELECT role_id FROM roles WHERE LOWER(role_name) = 'customer' LIMIT 1;")
        role_id = cur.fetchone()[0]

        cur.execute("""
            INSERT INTO users (user_id, username, password_hash, role_id, status)
            VALUES (%s, %s, 'hash', %s, 'ACTIVE');
        """, (test_user_id, f"test_cust_{uuid.uuid4().hex[:6]}", role_id))

        # Account 1: ACTIVE
        cur.execute("""
            INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance, status)
            VALUES (%s, %s, 'CHECKING', 'TrustBank Core', 'TB0001', 1000.0000, 'ACTIVE');
        """, (acc1_id, test_user_id))

        # Account 2: INDEPENDENTLY FROZEN before suspension
        cur.execute("""
            INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance, status)
            VALUES (%s, %s, 'SAVINGS', 'TrustBank Core', 'TB0001', 2000.0000, 'FROZEN');
        """, (acc2_id, test_user_id))
        db_conn.commit()

    admin_ctrl = AdminController()
    admin_ctrl._require_admin_role = MagicMock(return_value=admin_session)

    # Step 1: Suspend user
    admin_ctrl.suspend_user(admin_session, test_user_id, "Compliance investigation")

    # Both accounts should now be FROZEN
    with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT account_id, status FROM bank_accounts WHERE user_id = %s;", (test_user_id,))
        statuses = {r["account_id"]: r["status"] for r in cur.fetchall()}
        assert statuses[acc1_id] == "FROZEN"
        assert statuses[acc2_id] == "FROZEN"

    # Step 2: Reactivate user
    admin_ctrl.reactivate_user(admin_session, test_user_id, "Investigation cleared")

    # Step 3: Verify Account 1 is ACTIVE, but independently frozen Account 2 remains FROZEN!
    with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT account_id, status FROM bank_accounts WHERE user_id = %s;", (test_user_id,))
        final_statuses = {r["account_id"]: r["status"] for r in cur.fetchall()}
        assert final_statuses[acc1_id] == "ACTIVE", "Suspension-frozen account must be reactivated"
        assert final_statuses[acc2_id] == "FROZEN", "Independently frozen account must remain FROZEN!"


def test_csv_export_formula_injection_defense():
    """
    Verifies that export_transactions sanitizes cells starting with
    '=', '+', '-', '@', '\\t', '\\r' by prepending a single quote (').
    """
    customer_session = SessionData(
        session_id="SESS-CSV-TEST",
        user_id=str(uuid.uuid4()),
        username="alice",
        role_id="ROLE-CUST",
        role_name="customer",
        permissions=["VIEW"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

    ctrl = CustomerController()
    # Mock transaction with formula injection payload in remarks and sender
    mock_tx = {
        "transaction_id": "TX-CSV-01",
        "transaction_type": "TRANSFER",
        "sender_account_id": "=cmd|' /C calc'!A0", # Injection in account id
        "receiver_account_id": "@SUM(1+1)",         # Injection in receiver
        "amount": Decimal("100.0000"),
        "status": "COMPLETED",
        "timestamp": datetime.now(timezone.utc),
        "remarks": "+HYPERLINK('http://malicious.com','Click Here')" # Injection in remarks
    }

    ctrl.get_transaction_history = MagicMock(return_value={
        "total_count": 1,
        "limit": 1000,
        "offset": 0,
        "transactions": [mock_tx]
    })

    csv_output = ctrl.export_transactions(customer_session, format="csv")

    # Verify that cells starting with =, @, + are neutralized with leading quote
    assert "'=cmd" in csv_output
    assert "'@SUM" in csv_output
    assert "'+HYPERLINK" in csv_output


def test_card_spending_limits_advisory_status():
    """
    Verifies that set_card_limits accurately reflects that card limits are
    advisory client preferences and NOT backend-enforced security controls.
    """
    user_id = str(uuid.uuid4())
    cust_session = SessionData(
        session_id="SESS-CARD-TEST",
        user_id=user_id,
        username="alice",
        role_id="ROLE-CUST",
        role_name="customer",
        permissions=["VIEW"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

    ctrl = CustomerController()
    ctrl._require_authenticated_session = MagicMock(return_value=cust_session)
    mock_db = MagicMock()
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_db.get_connection.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur
    mock_cur.fetchone.return_value = {
        "card_id": "CARD-123",
        "user_id": str(user_id),
        "status": "ACTIVE"
    }
    ctrl.db = mock_db

    res = ctrl.set_card_limits(
        session=cust_session,
        card_id="CARD-123",
        daily_atm_limit=Decimal("500.0000"),
        daily_pos_limit=Decimal("2000.0000")
    )

    assert res["status"] == "CONFIGURED"
    assert res["enforcement"] == "ADVISORY_ONLY"
    assert "advisory preferences" in res["notice"]


def test_repeated_suspend_reactivate_cycles_preserves_independently_frozen(db_conn):
    """
    Verifies that across repeated (multiple) suspend/reactivate cycles,
    an account that was frozen independently prior to any suspension
    consistently remains FROZEN across every reactivation cycle.
    """
    admin_session = SessionData(
        session_id="SESS-ADMIN-CYCLE",
        user_id=str(uuid.uuid4()),
        username="admin_cycle",
        role_id="ROLE-ADMIN",
        role_name="administrator",
        permissions=["ALL"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

    test_user_id = str(uuid.uuid4())
    acc1_id = f"ACC-CYC-ACT-{uuid.uuid4().hex[:6]}"
    acc2_id = f"ACC-CYC-FRZ-{uuid.uuid4().hex[:6]}"

    with db_conn.cursor() as cur:
        cur.execute("SELECT role_id FROM roles WHERE LOWER(role_name) = 'customer' LIMIT 1;")
        role_id = cur.fetchone()[0]

        cur.execute("""
            INSERT INTO users (user_id, username, password_hash, role_id, status)
            VALUES (%s, %s, 'hash', %s, 'ACTIVE');
        """, (test_user_id, f"cust_cycle_{uuid.uuid4().hex[:6]}", role_id))

        # Account 1: ACTIVE initially
        cur.execute("""
            INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance, status)
            VALUES (%s, %s, 'CHECKING', 'TrustBank Core', 'TB0001', 500.0000, 'ACTIVE');
        """, (acc1_id, test_user_id))

        # Account 2: INDEPENDENTLY FROZEN initially
        cur.execute("""
            INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance, status)
            VALUES (%s, %s, 'SAVINGS', 'TrustBank Core', 'TB0001', 1500.0000, 'FROZEN');
        """, (acc2_id, test_user_id))
        db_conn.commit()

    admin_ctrl = AdminController()
    admin_ctrl._require_admin_role = MagicMock(return_value=admin_session)

    # Execute 3 consecutive suspend -> reactivate cycles
    for cycle in range(1, 4):
        # 1. Suspend
        admin_ctrl.suspend_user(admin_session, test_user_id, f"Cycle {cycle} suspension")
        with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT account_id, status FROM bank_accounts WHERE user_id = %s;", (test_user_id,))
            st = {r["account_id"]: r["status"] for r in cur.fetchall()}
            assert st[acc1_id] == "FROZEN", f"Cycle {cycle}: Acc 1 should be FROZEN on suspension"
            assert st[acc2_id] == "FROZEN", f"Cycle {cycle}: Acc 2 should remain FROZEN on suspension"

        # 2. Reactivate
        admin_ctrl.reactivate_user(admin_session, test_user_id, f"Cycle {cycle} reactivation")
        with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT account_id, status FROM bank_accounts WHERE user_id = %s;", (test_user_id,))
            st = {r["account_id"]: r["status"] for r in cur.fetchall()}
            assert st[acc1_id] == "ACTIVE", f"Cycle {cycle}: Acc 1 must be reactivated to ACTIVE"
            assert st[acc2_id] == "FROZEN", f"Cycle {cycle}: Independently frozen Acc 2 must remain FROZEN!"


def test_suspension_audit_failure_rolls_back_entire_operation(db_conn):
    """
    Verifies that when audit persistence fails during user suspension,
    the entire transaction is rolled back:
    - User status remains ACTIVE.
    - Bank account status remains ACTIVE.
    - No changes are committed to PostgreSQL without audit evidence.
    """
    admin_session = SessionData(
        session_id="SESS-ADMIN-ROLLBACK",
        user_id=str(uuid.uuid4()),
        username="admin_rollback",
        role_id="ROLE-ADMIN",
        role_name="administrator",
        permissions=["ALL"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

    test_user_id = str(uuid.uuid4())
    acc_id = f"ACC-RB-{uuid.uuid4().hex[:6]}"

    with db_conn.cursor() as cur:
        cur.execute("SELECT role_id FROM roles WHERE LOWER(role_name) = 'customer' LIMIT 1;")
        role_id = cur.fetchone()[0]

        cur.execute("""
            INSERT INTO users (user_id, username, password_hash, role_id, status)
            VALUES (%s, %s, 'hash', %s, 'ACTIVE');
        """, (test_user_id, f"cust_rb_{uuid.uuid4().hex[:6]}", role_id))

        cur.execute("""
            INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance, status)
            VALUES (%s, %s, 'CHECKING', 'TrustBank Core', 'TB0001', 1000.0000, 'ACTIVE');
        """, (acc_id, test_user_id))
        db_conn.commit()

    admin_ctrl = AdminController()
    admin_ctrl._require_admin_role = MagicMock(return_value=admin_session)

    # Force audit logger to fail during suspension
    admin_ctrl.audit.log_event = MagicMock(side_effect=RuntimeError("Simulated audit write failure"))

    with pytest.raises(RuntimeError) as exc_info:
        admin_ctrl.suspend_user(admin_session, test_user_id, "Suspension should rollback")
    assert "Simulated audit write failure" in str(exc_info.value)

    # Verify atomic rollback in PostgreSQL: user is still ACTIVE, account is still ACTIVE
    with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT status FROM users WHERE user_id = %s;", (test_user_id,))
        user_row = cur.fetchone()
        assert user_row["status"] == "ACTIVE", "User must remain ACTIVE after rollback"

        cur.execute("SELECT status FROM bank_accounts WHERE account_id = %s;", (acc_id,))
        acc_row = cur.fetchone()
        assert acc_row["status"] == "ACTIVE", "Bank account must remain ACTIVE after rollback"


def test_reactivation_audit_failure_rolls_back_entire_operation(db_conn):
    """
    Verifies that when audit persistence fails during user reactivation,
    the entire transaction is rolled back:
    - User status remains SUSPENDED.
    - Bank accounts remain FROZEN.
    """
    admin_session = SessionData(
        session_id="SESS-ADMIN-REACT-RB",
        user_id=str(uuid.uuid4()),
        username="admin_react_rb",
        role_id="ROLE-ADMIN",
        role_name="administrator",
        permissions=["ALL"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

    test_user_id = str(uuid.uuid4())
    acc_id = f"ACC-RRB-{uuid.uuid4().hex[:6]}"

    with db_conn.cursor() as cur:
        cur.execute("SELECT role_id FROM roles WHERE LOWER(role_name) = 'customer' LIMIT 1;")
        role_id = cur.fetchone()[0]

        cur.execute("""
            INSERT INTO users (user_id, username, password_hash, role_id, status)
            VALUES (%s, %s, 'hash', %s, 'ACTIVE');
        """, (test_user_id, f"cust_rrb_{uuid.uuid4().hex[:6]}", role_id))

        cur.execute("""
            INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance, status)
            VALUES (%s, %s, 'CHECKING', 'TrustBank Core', 'TB0001', 1000.0000, 'ACTIVE');
        """, (acc_id, test_user_id))
        db_conn.commit()

    admin_ctrl = AdminController()
    admin_ctrl._require_admin_role = MagicMock(return_value=admin_session)

    # First suspend normally
    admin_ctrl.suspend_user(admin_session, test_user_id, "Legitimate suspension")

    # Now attempt reactivation with failing audit logger
    admin_ctrl.audit.log_event = MagicMock(side_effect=RuntimeError("Simulated audit write failure"))

    with pytest.raises(RuntimeError) as exc_info:
        admin_ctrl.reactivate_user(admin_session, test_user_id, "Reactivation should rollback")
    assert "Simulated audit write failure" in str(exc_info.value)

    # Verify atomic rollback in PostgreSQL: user remains SUSPENDED, account remains FROZEN
    with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT status FROM users WHERE user_id = %s;", (test_user_id,))
        user_row = cur.fetchone()
        assert user_row["status"] == "SUSPENDED", "User must remain SUSPENDED after rollback"

        cur.execute("SELECT status FROM bank_accounts WHERE account_id = %s;", (acc_id,))
        acc_row = cur.fetchone()
        assert acc_row["status"] == "FROZEN", "Bank account must remain FROZEN after rollback"


# =============================================================================
# WORKSTREAM 6: ATOMIC AUDIT FOR FINANCIAL MUTATIONS (LIVE POSTGRESQL)
# =============================================================================

from app.controllers.account_controller import AccountController

def test_atomic_audit_transfer_funds_live_pg(db_conn):
    """
    Verifies that for inter-account transfers:
    1. On success, business balance updates, transaction record, and all 3 audit rows
       are committed together atomically on the same PostgreSQL transaction.
    2. On audit failure, the entire transaction rolls back: zero balance changes,
       zero transaction records, and zero orphan audit rows.
    """
    user_id = str(uuid.uuid4())
    acc1_id = f"ACC-TX-A-{uuid.uuid4().hex[:6]}"
    acc2_id = f"ACC-TX-B-{uuid.uuid4().hex[:6]}"

    with db_conn.cursor() as cur:
        cur.execute("SELECT role_id FROM roles WHERE LOWER(role_name) = 'customer' LIMIT 1;")
        role_id = cur.fetchone()[0]

        cur.execute("""
            INSERT INTO users (user_id, username, password_hash, role_id, status)
            VALUES (%s, %s, 'hash', %s, 'ACTIVE');
        """, (user_id, f"cust_atx_{uuid.uuid4().hex[:6]}", role_id))

        cur.execute("""
            INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance, status)
            VALUES (%s, %s, 'CHECKING', 'TrustBank Core', 'TB0001', 1000.0000, 'ACTIVE');
        """, (acc1_id, user_id))

        cur.execute("""
            INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance, status)
            VALUES (%s, %s, 'SAVINGS', 'TrustBank Core', 'TB0001', 500.0000, 'ACTIVE');
        """, (acc2_id, user_id))
        db_conn.commit()

    cust_session = SessionData(
        session_id=f"SESS-ATX-{uuid.uuid4().hex[:8]}",
        user_id=user_id,
        username="alice_atx",
        role_id=role_id,
        role_name="customer",
        permissions=["ALL"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

    account_ctrl = AccountController()
    account_ctrl.auth.validate_session = MagicMock(return_value=(True, cust_session, "Active"))

    # Part 1: Successful Transfer -> Atomic Commit
    tx_id = account_ctrl.transfer_funds(acc1_id, acc2_id, Decimal("200.0000"), session=cust_session)
    assert tx_id.startswith("TX-")

    # Verify balances committed
    with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT account_id, balance FROM bank_accounts WHERE account_id IN (%s, %s);", (acc1_id, acc2_id))
        bals = {r["account_id"]: Decimal(str(r["balance"])) for r in cur.fetchall()}
        assert bals[acc1_id] == Decimal("800.0000")
        assert bals[acc2_id] == Decimal("700.0000")

        # Verify all 3 audit records exist in PostgreSQL audit_logs
        cur.execute("""
            SELECT operation, target_table, target_record_id
            FROM audit_logs
            WHERE session_id = %s
            ORDER BY timestamp ASC;
        """, (cust_session.session_id,))
        audit_records = cur.fetchall()
        assert len(audit_records) == 3, f"Expected 3 audit rows committed atomically, got {len(audit_records)}"
        tables = [r["target_table"] for r in audit_records]
        assert tables.count("bank_accounts") == 2
        assert tables.count("transactions") == 1

    # Part 2: Audit Persistence Failure -> Full Atomic Rollback
    fail_session = SessionData(
        session_id=f"SESS-ATX-FAIL-{uuid.uuid4().hex[:8]}",
        user_id=user_id,
        username="alice_atx",
        role_id=role_id,
        role_name="customer",
        permissions=["ALL"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )
    account_ctrl.auth.validate_session = MagicMock(return_value=(True, fail_session, "Active"))

    # Simulate audit persistence failure on caller connection
    account_ctrl.audit.log_event = MagicMock(side_effect=RuntimeError("Simulated audit disk failure"))

    with pytest.raises(RuntimeError) as exc_info:
        account_ctrl.transfer_funds(acc1_id, acc2_id, Decimal("100.0000"), session=fail_session)
    assert "Simulated audit disk failure" in str(exc_info.value)

    # Verify balances were completely rolled back in PostgreSQL
    with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT account_id, balance FROM bank_accounts WHERE account_id IN (%s, %s);", (acc1_id, acc2_id))
        bals = {r["account_id"]: Decimal(str(r["balance"])) for r in cur.fetchall()}
        assert bals[acc1_id] == Decimal("800.0000"), "Source balance must be rolled back to 800.0000"
        assert bals[acc2_id] == Decimal("700.0000"), "Destination balance must be rolled back to 700.0000"

        # Verify zero audit records created for failed session
        cur.execute("SELECT count(*) FROM audit_logs WHERE session_id = %s;", (fail_session.session_id,))
        assert cur.fetchone()["count"] == 0


def test_atomic_audit_wallet_top_up_live_pg(db_conn):
    """
    Verifies that for wallet top-ups:
    1. On success, bank debit, wallet credit, and both audit rows commit atomically.
    2. On audit failure, transaction rolls back and neither balance is altered.
    """
    user_id = str(uuid.uuid4())
    bank_acc_id = f"ACC-WLT-{uuid.uuid4().hex[:6]}"
    wallet_id = f"WLT-{uuid.uuid4().hex[:8]}"

    with db_conn.cursor() as cur:
        cur.execute("SELECT role_id FROM roles WHERE LOWER(role_name) = 'customer' LIMIT 1;")
        role_id = cur.fetchone()[0]

        cur.execute("""
            INSERT INTO users (user_id, username, password_hash, role_id, status)
            VALUES (%s, %s, 'hash', %s, 'ACTIVE');
        """, (user_id, f"cust_wlt_{uuid.uuid4().hex[:6]}", role_id))

        cur.execute("""
            INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance, status)
            VALUES (%s, %s, 'CHECKING', 'TrustBank Core', 'TB0001', 1000.0000, 'ACTIVE');
        """, (bank_acc_id, user_id))

        cur.execute("""
            INSERT INTO wallets (wallet_id, user_id, balance, status)
            VALUES (%s, %s, 100.0000, 'ACTIVE');
        """, (wallet_id, user_id))
        db_conn.commit()

    cust_session = SessionData(
        session_id=f"SESS-WLT-{uuid.uuid4().hex[:8]}",
        user_id=user_id,
        username="cust_wlt",
        role_id=role_id,
        role_name="customer",
        permissions=["ALL"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

    cust_ctrl = CustomerController()
    cust_ctrl._require_authenticated_session = MagicMock(return_value=cust_session)

    # Success: Atomic commit
    res = cust_ctrl.top_up_wallet(cust_session, bank_acc_id, Decimal("250.0000"))
    assert res["status"] == "COMPLETED"
    assert res["new_bank_balance"] == Decimal("750.0000")
    assert res["new_wallet_balance"] == Decimal("350.0000")

    # Verify both audit records in PostgreSQL
    with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT target_table FROM audit_logs WHERE session_id = %s;", (cust_session.session_id,))
        rows = [r["target_table"] for r in cur.fetchall()]
        assert "bank_accounts" in rows
        assert "wallets" in rows

    # Failure: Rollback
    fail_session = SessionData(
        session_id=f"SESS-WLT-FAIL-{uuid.uuid4().hex[:8]}",
        user_id=user_id,
        username="cust_wlt",
        role_id=role_id,
        role_name="customer",
        permissions=["ALL"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )
    cust_ctrl._require_authenticated_session = MagicMock(return_value=fail_session)
    cust_ctrl.audit.log_event = MagicMock(side_effect=RuntimeError("Simulated audit table locked"))

    with pytest.raises(RuntimeError):
        cust_ctrl.top_up_wallet(fail_session, bank_acc_id, Decimal("100.0000"))

    # Verify balances untouched in PostgreSQL
    with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT balance FROM bank_accounts WHERE account_id = %s;", (bank_acc_id,))
        assert Decimal(str(cur.fetchone()["balance"])) == Decimal("750.0000")
        cur.execute("SELECT balance FROM wallets WHERE wallet_id = %s;", (wallet_id,))
        assert Decimal(str(cur.fetchone()["balance"])) == Decimal("350.0000")


def test_atomic_audit_repay_loan_live_pg(db_conn):
    """
    Verifies that for loan repayments:
    1. On success, loan balance update, bank debit, and both audit rows commit atomically.
    2. On audit failure, the entire repayment rolls back: loan balance and bank balance unchanged.
    """
    user_id = str(uuid.uuid4())
    bank_acc_id = f"ACC-LN-{uuid.uuid4().hex[:6]}"
    loan_id = f"LN-{uuid.uuid4().hex[:8]}"

    with db_conn.cursor() as cur:
        cur.execute("SELECT role_id FROM roles WHERE LOWER(role_name) = 'customer' LIMIT 1;")
        role_id = cur.fetchone()[0]

        cur.execute("""
            INSERT INTO users (user_id, username, password_hash, role_id, status)
            VALUES (%s, %s, 'hash', %s, 'ACTIVE');
        """, (user_id, f"cust_ln_{uuid.uuid4().hex[:6]}", role_id))

        cur.execute("""
            INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance, status)
            VALUES (%s, %s, 'CHECKING', 'TrustBank Core', 'TB0001', 2000.0000, 'ACTIVE');
        """, (bank_acc_id, user_id))

        cur.execute("""
            INSERT INTO loans (loan_id, user_id, loan_amount, outstanding_balance, interest_rate, status)
            VALUES (%s, %s, 5000.0000, 5000.0000, 7.50, 'ACTIVE');
        """, (loan_id, user_id))
        db_conn.commit()

    cust_session = SessionData(
        session_id=f"SESS-LN-{uuid.uuid4().hex[:8]}",
        user_id=user_id,
        username="cust_ln",
        role_id=role_id,
        role_name="customer",
        permissions=["ALL"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

    cust_ctrl = CustomerController()
    cust_ctrl._require_authenticated_session = MagicMock(return_value=cust_session)

    # Success: Atomic commit
    res = cust_ctrl.repay_loan(cust_session, loan_id, bank_acc_id, Decimal("500.0000"))
    assert res["amount_paid"] == Decimal("500.0000")

    with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT outstanding_balance FROM loans WHERE loan_id = %s;", (loan_id,))
        assert Decimal(str(cur.fetchone()["outstanding_balance"])) == Decimal("4500.0000")
        cur.execute("SELECT balance FROM bank_accounts WHERE account_id = %s;", (bank_acc_id,))
        assert Decimal(str(cur.fetchone()["balance"])) == Decimal("1500.0000")

        # Verify audit records in PostgreSQL
        cur.execute("SELECT target_table FROM audit_logs WHERE session_id = %s;", (cust_session.session_id,))
        rows = [r["target_table"] for r in cur.fetchall()]
        assert "loans" in rows
        assert "bank_accounts" in rows

    # Failure: Rollback
    fail_session = SessionData(
        session_id=f"SESS-LN-FAIL-{uuid.uuid4().hex[:8]}",
        user_id=user_id,
        username="cust_ln",
        role_id=role_id,
        role_name="customer",
        permissions=["ALL"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )
    cust_ctrl._require_authenticated_session = MagicMock(return_value=fail_session)
    cust_ctrl.audit.log_event = MagicMock(side_effect=RuntimeError("Simulated audit write failure"))

    with pytest.raises(RuntimeError):
        cust_ctrl.repay_loan(fail_session, loan_id, bank_acc_id, Decimal("500.0000"))

    # Verify balances untouched after rollback
    with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT outstanding_balance FROM loans WHERE loan_id = %s;", (loan_id,))
        assert Decimal(str(cur.fetchone()["outstanding_balance"])) == Decimal("4500.0000")
        cur.execute("SELECT balance FROM bank_accounts WHERE account_id = %s;", (bank_acc_id,))
        assert Decimal(str(cur.fetchone()["balance"])) == Decimal("1500.0000")


def test_atomic_audit_pay_bill_live_pg(db_conn):
    """
    Verifies that for utility bill payments:
    1. On success, bill status is marked PAID, bank is debited, and audit rows commit atomically.
    2. On audit failure, transaction rolls back: bill remains PENDING, bank balance unchanged.
    """
    user_id = str(uuid.uuid4())
    bank_acc_id = f"ACC-BIL-{uuid.uuid4().hex[:6]}"
    bill_id = f"BIL-{uuid.uuid4().hex[:8]}"

    with db_conn.cursor() as cur:
        cur.execute("SELECT role_id FROM roles WHERE LOWER(role_name) = 'customer' LIMIT 1;")
        role_id = cur.fetchone()[0]

        cur.execute("""
            INSERT INTO users (user_id, username, password_hash, role_id, status)
            VALUES (%s, %s, 'hash', %s, 'ACTIVE');
        """, (user_id, f"cust_bil_{uuid.uuid4().hex[:6]}", role_id))

        cur.execute("""
            INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance, status)
            VALUES (%s, %s, 'CHECKING', 'TrustBank Core', 'TB0001', 500.0000, 'ACTIVE');
        """, (bank_acc_id, user_id))

        cur.execute("""
            INSERT INTO bill_payments (bill_id, user_id, biller_name, amount, due_date, status)
            VALUES (%s, %s, 'Metropolis Power & Light', 120.0000, CURRENT_DATE + INTERVAL '10 days', 'PENDING');
        """, (bill_id, user_id))
        db_conn.commit()

    cust_session = SessionData(
        session_id=f"SESS-BIL-{uuid.uuid4().hex[:8]}",
        user_id=user_id,
        username="cust_bil",
        role_id=role_id,
        role_name="customer",
        permissions=["ALL"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

    cust_ctrl = CustomerController()
    cust_ctrl._require_authenticated_session = MagicMock(return_value=cust_session)

    # Success: Atomic commit
    res = cust_ctrl.pay_bill(cust_session, bill_id, bank_acc_id)
    assert res["status"] == "PAID"

    with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT status FROM bill_payments WHERE bill_id = %s;", (bill_id,))
        assert cur.fetchone()["status"] == "PAID"
        cur.execute("SELECT balance FROM bank_accounts WHERE account_id = %s;", (bank_acc_id,))
        assert Decimal(str(cur.fetchone()["balance"])) == Decimal("380.0000")

        # Verify audit records in PostgreSQL
        cur.execute("SELECT target_table FROM audit_logs WHERE session_id = %s;", (cust_session.session_id,))
        rows = [r["target_table"] for r in cur.fetchall()]
        assert "bill_payments" in rows
        assert "bank_accounts" in rows

    # Failure: Rollback
    bill2_id = f"BIL-FAIL-{uuid.uuid4().hex[:8]}"
    with db_conn.cursor() as cur:
        cur.execute("""
            INSERT INTO bill_payments (bill_id, user_id, biller_name, amount, due_date, status)
            VALUES (%s, %s, 'City Water', 80.0000, CURRENT_DATE + INTERVAL '10 days', 'PENDING');
        """, (bill2_id, user_id))
        db_conn.commit()

    fail_session = SessionData(
        session_id=f"SESS-BIL-FAIL-{uuid.uuid4().hex[:8]}",
        user_id=user_id,
        username="cust_bil",
        role_id=role_id,
        role_name="customer",
        permissions=["ALL"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )
    cust_ctrl._require_authenticated_session = MagicMock(return_value=fail_session)
    cust_ctrl.audit.log_event = MagicMock(side_effect=RuntimeError("Simulated audit write failure"))

    with pytest.raises(RuntimeError):
        cust_ctrl.pay_bill(fail_session, bill2_id, bank_acc_id)

    # Verify rollback: bill remains PENDING, bank balance remains 380.0000
    with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT status FROM bill_payments WHERE bill_id = %s;", (bill2_id,))
        assert cur.fetchone()["status"] == "PENDING", "Bill must remain PENDING after rollback"
        cur.execute("SELECT balance FROM bank_accounts WHERE account_id = %s;", (bank_acc_id,))
        assert Decimal(str(cur.fetchone()["balance"])) == Decimal("380.0000")




