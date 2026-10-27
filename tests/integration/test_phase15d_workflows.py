"""
Integration Tests for Phase 15-D: Operations, Compliance & Administration Workflows
Validates real PostgreSQL database operations, role authorization boundaries,
atomic transactions, state transitions, and audit trails against the live database:
- Operations: KYC queue review (APPROVE/REJECT legal transitions), support ticket status transitions,
  customer search & dossier isolation (zero balance manipulation).
- Compliance: Fraud alert triage (UNDER_INVESTIGATION, DISMISSED, triage history in JSONB),
  synthetic AML screening (high-value transfers, velocity bursts, duplicate alert suppression),
  and multi-criteria ledger reporting.
- Administration: Customer account suspension & reactivation lifecycle, session invalidation,
  admin self-suspension guard, searchable audit log inspector (read-only least privilege),
  and safe configuration inspector (complete secret redaction).
"""

import sys
import os
import pytest
from decimal import Decimal
from datetime import datetime, timezone
import psycopg2
from psycopg2.extras import RealDictCursor
import json
import uuid

root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
sys.path.insert(0, os.path.join(root_dir, "system_b_fintech"))
sys.path.insert(0, os.path.join(root_dir, "scripts"))

from app.config import get_db_url
from app.db.connection import DatabaseAdapter
from app.controllers.auth_controller import AuthController, SessionData
from app.controllers.operations_controller import OperationsController
from app.controllers.compliance_controller import ComplianceController
from app.controllers.admin_controller import AdminController
from seed_fintech_data import get_demo_credentials

# =============================================================================
# FIXTURES
# =============================================================================

@pytest.fixture
def db_conn():
    """Provides isolated per-test database connection with automatic cleanup."""
    conn = psycopg2.connect(get_db_url())
    yield conn
    try:
        conn.rollback()
    except Exception:
        pass
    conn.close()

@pytest.fixture(scope="module")
def ops_session():
    """Authenticates Operations Specialist (ops_sarah) against PostgreSQL."""
    auth = AuthController()
    creds = get_demo_credentials()
    ok, session, msg = auth.authenticate("ops_sarah", creds["ops"])
    assert ok is True, f"Failed to authenticate ops_sarah: {msg}"
    yield session
    conn = psycopg2.connect(get_db_url())
    with conn.cursor() as cur:
        cur.execute("DELETE FROM sessions WHERE session_id = %s;", (session.session_id,))
        conn.commit()
    conn.close()

@pytest.fixture(scope="module")
def compliance_session():
    """Authenticates Compliance Analyst (analyst) against PostgreSQL."""
    auth = AuthController()
    creds = get_demo_credentials()
    ok, session, msg = auth.authenticate("analyst", creds["compliance"])
    assert ok is True, f"Failed to authenticate analyst: {msg}"
    yield session
    conn = psycopg2.connect(get_db_url())
    with conn.cursor() as cur:
        cur.execute("DELETE FROM sessions WHERE session_id = %s;", (session.session_id,))
        conn.commit()
    conn.close()

@pytest.fixture(scope="module")
def admin_session():
    """Authenticates Administrator (admin) against PostgreSQL."""
    auth = AuthController()
    creds = get_demo_credentials()
    ok, session, msg = auth.authenticate("admin", creds["admin"])
    assert ok is True, f"Failed to authenticate admin: {msg}"
    yield session
    conn = psycopg2.connect(get_db_url())
    with conn.cursor() as cur:
        cur.execute("DELETE FROM sessions WHERE session_id = %s;", (session.session_id,))
        conn.commit()
    conn.close()

@pytest.fixture(scope="module")
def customer_session():
    """Authenticates Customer (alice) against PostgreSQL."""
    auth = AuthController()
    creds = get_demo_credentials()
    ok, session, msg = auth.authenticate("alice", creds["customer"])
    assert ok is True, f"Failed to authenticate alice: {msg}"
    yield session
    conn = psycopg2.connect(get_db_url())
    with conn.cursor() as cur:
        cur.execute("DELETE FROM sessions WHERE session_id = %s;", (session.session_id,))
        conn.commit()
    conn.close()


# =============================================================================
# 1. OPERATIONS WORKFLOW INTEGRATION TESTS
# =============================================================================

def test_operations_role_enforcement_live_db(ops_session, customer_session):
    """Verifies customer session is rejected from Operations controller on live DB."""
    ops_ctrl = OperationsController()

    # Customer denied
    with pytest.raises(PermissionError, match="not authorized for Operations portal"):
        ops_ctrl.get_kyc_queue(customer_session)

    with pytest.raises(PermissionError, match="not authorized for Operations portal"):
        ops_ctrl.search_customers(customer_session, query="alice")

    # Operations permitted
    kyc_queue = ops_ctrl.get_kyc_queue(ops_session)
    assert isinstance(kyc_queue, list)
    assert len(kyc_queue) >= 1

def test_operations_kyc_review_workflow_live_db(ops_session, db_conn):
    """Verifies end-to-end KYC review transition on live PostgreSQL database."""
    ops_ctrl = OperationsController()
    test_kid = str(uuid.uuid4())

    # Get alice user_id
    with db_conn.cursor() as cur:
        cur.execute("SELECT user_id FROM users WHERE username = 'alice';")
        alice_uid = cur.fetchone()[0]

        # Insert a temporary pending KYC submission
        cur.execute("""
            INSERT INTO kyc_records (kyc_id, user_id, document_type, document_number, status, created_at)
            VALUES (%s, %s, 'PASSPORT', 'TESTPASS9999', 'PENDING', CURRENT_TIMESTAMP);
        """, (test_kid, alice_uid))
        db_conn.commit()

    try:
        # 1. Review and APPROVE
        res = ops_ctrl.review_kyc(ops_session, kyc_id=test_kid, action="APPROVE", notes="Verified clear passport")
        assert res["status"] == "VERIFIED"
        assert res["reviewed_by"] == "ops_sarah"

        # Verify in database
        with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT status, verified_at FROM kyc_records WHERE kyc_id = %s;", (test_kid,))
            row = cur.fetchone()
            assert row["status"] == "VERIFIED"
            assert row["verified_at"] is not None

        # 2. Re-reviewing already VERIFIED record safely rejected
        with pytest.raises(ValueError, match="Invalid state transition.*VERIFIED.*Only PENDING"):
            ops_ctrl.review_kyc(ops_session, kyc_id=test_kid, action="REJECT", notes="Cannot reject verified")

    finally:
        # Cleanup test KYC record
        with db_conn.cursor() as cur:
            cur.execute("DELETE FROM kyc_records WHERE kyc_id = %s;", (test_kid,))
            db_conn.commit()

def test_operations_support_ticket_workflow_live_db(ops_session, db_conn):
    """Verifies support ticket status transition and staff notes recording on live DB."""
    ops_ctrl = OperationsController()
    test_tid = f"TCK-TEST-{uuid.uuid4().hex[:6].upper()}"

    with db_conn.cursor() as cur:
        cur.execute("SELECT user_id FROM users WHERE username = 'alice';")
        alice_uid = cur.fetchone()[0]

        cur.execute("""
            INSERT INTO support_tickets (ticket_id, user_id, subject, category, priority, status, message, created_at, updated_at)
            VALUES (%s, %s, 'Live Test Inquiry', 'ACCOUNT', 'NORMAL', 'OPEN', 'Customer initial inquiry', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
        """, (test_tid, alice_uid))
        db_conn.commit()

    try:
        # 1. Transition OPEN -> IN_PROGRESS
        res1 = ops_ctrl.update_ticket_status(ops_session, ticket_id=test_tid, new_status="IN_PROGRESS", resolution_notes="Investigating account question")
        assert res1["status"] == "IN_PROGRESS"
        assert "Staff Note by ops_sarah" in res1["message"]

        # 2. Transition IN_PROGRESS -> RESOLVED
        res2 = ops_ctrl.update_ticket_status(ops_session, ticket_id=test_tid, new_status="RESOLVED", resolution_notes="Resolved inquiry successfully")
        assert res2["status"] == "RESOLVED"

        # Verify in database
        with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT status, message FROM support_tickets WHERE ticket_id = %s;", (test_tid,))
            db_row = cur.fetchone()
            assert db_row["status"] == "RESOLVED"
            assert "Resolved inquiry successfully" in db_row["message"]

    finally:
        with db_conn.cursor() as cur:
            cur.execute("DELETE FROM support_tickets WHERE ticket_id = %s;", (test_tid,))
            db_conn.commit()

def test_operations_customer_search_and_dossier_live_db(ops_session, db_conn):
    """Verifies customer directory search and read-only customer dossier against live DB."""
    ops_ctrl = OperationsController()

    # Search for alice
    results = ops_ctrl.search_customers(ops_session, query="alice")
    assert len(results) >= 1
    alice_entry = next(r for r in results if r["username"] == "alice")
    assert alice_entry["account_status"] == "ACTIVE"
    assert alice_entry["total_bank_accounts"] >= 1
    assert isinstance(alice_entry["aggregate_balance"], Decimal)
    assert "password_hash" not in alice_entry

    # Get customer dossier
    dossier = ops_ctrl.get_customer_account_report(ops_session, user_id=alice_entry["user_id"])
    assert dossier["customer"]["username"] == "alice"
    assert "password" not in dossier["customer"]
    assert len(dossier["accounts"]) >= 1
    assert len(dossier["cards"]) >= 1
    assert "•••• •••• ••••" in dossier["cards"][0]["masked_pan"]
    assert dossier["report_generated_by"] == "ops_sarah"


# =============================================================================
# 2. COMPLIANCE & AML WORKFLOW INTEGRATION TESTS
# =============================================================================

def test_compliance_role_enforcement_live_db(compliance_session, customer_session):
    """Verifies customer is rejected from Compliance portal workflows on live DB."""
    comp_ctrl = ComplianceController()

    # Customer denied
    with pytest.raises(PermissionError, match="not authorized for Compliance portal"):
        comp_ctrl.get_fraud_alerts(customer_session)

    with pytest.raises(PermissionError, match="not authorized for Compliance portal"):
        comp_ctrl.screen_transactions_for_aml(customer_session)

    # Compliance analyst permitted
    alerts = comp_ctrl.get_fraud_alerts(compliance_session)
    assert isinstance(alerts, list)

def test_compliance_fraud_alert_triage_live_db(compliance_session, db_conn):
    """Verifies live fraud alert triage, note persistence, and triage trail in JSONB."""
    comp_ctrl = ComplianceController()
    test_aid = f"ALT-TEST-{uuid.uuid4().hex[:6].upper()}"

    with db_conn.cursor() as cur:
        cur.execute("SELECT user_id FROM users WHERE username = 'david_flagged';")
        david_uid = cur.fetchone()[0]

        cur.execute("""
            INSERT INTO fraud_alerts (alert_id, transaction_id, user_id, rule_name, severity, risk_score, details, status, created_at)
            VALUES (%s, NULL, %s, 'RAPID_VELOCITY', 'HIGH', 85, '{"initial_flag": "test"}', 'PENDING', CURRENT_TIMESTAMP);
        """, (test_aid, david_uid))
        db_conn.commit()

    try:
        # 1. Triage to UNDER_INVESTIGATION
        res1 = comp_ctrl.triage_fraud_alert(
            compliance_session,
            alert_id=test_aid,
            new_status="UNDER_INVESTIGATION",
            resolution_notes="Contacting account holder for verification"
        )
        assert res1["status"] == "UNDER_INVESTIGATION"

        # Verify JSONB triage history in database
        with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT status, details FROM fraud_alerts WHERE alert_id = %s;", (test_aid,))
            row = cur.fetchone()
            assert row["status"] == "UNDER_INVESTIGATION"
            details = row["details"]
            assert "triage_history" in details
            assert len(details["triage_history"]) == 1
            assert details["triage_history"][0]["staff_username"] == "analyst"
            assert details["triage_history"][0]["to_status"] == "UNDER_INVESTIGATION"

        # 2. Triage to DISMISSED
        res2 = comp_ctrl.triage_fraud_alert(
            compliance_session,
            alert_id=test_aid,
            new_status="DISMISSED",
            resolution_notes="Legitimate customer transaction confirmed"
        )
        assert res2["status"] == "DISMISSED"

        # 3. Terminal state cannot be reopened
        with pytest.raises(ValueError, match="closed as 'DISMISSED' and cannot be modified"):
            comp_ctrl.triage_fraud_alert(
                compliance_session,
                alert_id=test_aid,
                new_status="CONFIRMED_FRAUD",
                resolution_notes="Attempt to reopen dismissed alert"
            )

    finally:
        with db_conn.cursor() as cur:
            cur.execute("DELETE FROM fraud_alerts WHERE alert_id = %s;", (test_aid,))
            db_conn.commit()

def test_compliance_synthetic_aml_screening_and_duplicate_suppression_live_db(compliance_session):
    """Verifies AML screening prototype runs over live transactions and suppresses duplicates."""
    comp_ctrl = ComplianceController()

    # Pass 1: Run screening
    result1 = comp_ctrl.screen_transactions_for_aml(compliance_session)
    assert result1["status"] == "COMPLETED"
    assert result1["scanned_transactions"] >= 0
    assert "Synthetic AML Screening Prototype" in result1["disclaimer"]

    # Pass 2: Run screening again immediately -> 0 duplicates created
    result2 = comp_ctrl.screen_transactions_for_aml(compliance_session)
    assert result2["new_alerts_created"] == 0

def test_compliance_ledger_and_export_live_db(compliance_session):
    """Verifies compliance ledger queries and summary report compiling on live DB."""
    comp_ctrl = ComplianceController()

    # Query completed transactions
    ledger = comp_ctrl.get_compliance_ledger(compliance_session, status="COMPLETED", limit=10)
    assert ledger["total_count"] >= 1
    assert len(ledger["transactions"]) >= 1
    assert isinstance(ledger["transactions"][0]["amount"], Decimal)

    # Export report summary
    report = comp_ctrl.export_compliance_report(compliance_session)
    assert report["monitored_transactions"] >= 1
    assert report["total_settled_volume"] > Decimal("0")
    assert "Simulated prototype reporting" in report["regulatory_disclaimer"]


# =============================================================================
# 3. ADMINISTRATION WORKFLOW INTEGRATION TESTS
# =============================================================================

def test_admin_role_enforcement_live_db(admin_session, ops_session, customer_session):
    """Verifies non-admin roles (customer, operations) are denied from Admin controller on live DB."""
    admin_ctrl = AdminController()

    # Customer denied
    with pytest.raises(PermissionError, match="not authorized for Administration portal"):
        admin_ctrl.get_users(customer_session)

    # Operations denied
    with pytest.raises(PermissionError, match="not authorized for Administration portal"):
        admin_ctrl.get_users(ops_session)

    # Administrator permitted
    users = admin_ctrl.get_users(admin_session)
    assert isinstance(users, list)
    assert len(users) >= 4

def test_admin_suspend_and_reactivate_customer_lifecycle_live_db(admin_session, db_conn):
    """Verifies customer suspension, session invalidation, and reactivation lifecycle on live DB."""
    admin_ctrl = AdminController()
    auth = AuthController()

    test_uid = str(uuid.uuid4())
    test_uname = f"test_cust_{uuid.uuid4().hex[:6]}"
    test_acc_id = f"ACC-TEST-{uuid.uuid4().hex[:6].upper()}"
    test_sess_id = f"SESS-TEST-{uuid.uuid4().hex[:12]}"

    # Setup temporary test customer with active account and active session
    with db_conn.cursor() as cur:
        cur.execute("""
            INSERT INTO users (user_id, username, password_hash, role_id, status, created_at)
            VALUES (%s, %s, 'v1:pbkdf2:dummy', 'R1', 'ACTIVE', CURRENT_TIMESTAMP);
        """, (test_uid, test_uname))

        cur.execute("""
            INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance, status, created_at, updated_at)
            VALUES (%s, %s, 'SAVINGS', 'ETP Bank', 'ETP01', 5000.0000, 'ACTIVE', CURRENT_TIMESTAMP, CURRENT_TIMESTAMP);
        """, (test_acc_id, test_uid))

        cur.execute("""
            INSERT INTO sessions (session_id, user_id, ip_address, login_time, status)
            VALUES (%s, %s, '127.0.0.1', CURRENT_TIMESTAMP, 'ACTIVE');
        """, (test_sess_id, test_uid))
        db_conn.commit()

    try:
        # Pre-condition: Session is valid
        is_valid, _, _ = auth.validate_session(test_sess_id)
        assert is_valid is True, "Pre-condition failed: Test session should be active"

        # 1. Admin self-suspension guard
        with pytest.raises(ValueError, match="cannot suspend their own active account"):
            admin_ctrl.suspend_user(admin_session, user_id=admin_session.user_id, reason="Accidental self lockout")

        # 2. Suspend test user
        susp_res = admin_ctrl.suspend_user(admin_session, user_id=test_uid, reason="Integration test suspension")
        assert susp_res["status"] == "SUSPENDED"
        assert susp_res["frozen_accounts_count"] == 1
        assert susp_res["terminated_sessions_count"] == 1

        # Verify DB state: user suspended, account frozen
        with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT status FROM users WHERE user_id = %s;", (test_uid,))
            assert cur.fetchone()["status"] == "SUSPENDED"

            cur.execute("SELECT status FROM bank_accounts WHERE account_id = %s;", (test_acc_id,))
            assert cur.fetchone()["status"] == "FROZEN"

            cur.execute("SELECT count(*) as count FROM sessions WHERE session_id = %s;", (test_sess_id,))
            assert cur.fetchone()["count"] == 0

        # Verify session is now INVALID and blocked
        is_valid_after, _, _ = auth.validate_session(test_sess_id)
        assert is_valid_after is False

        # 3. Reactivate test user
        react_res = admin_ctrl.reactivate_user(admin_session, user_id=test_uid, reason="Integration test reactivation")
        assert react_res["status"] == "ACTIVE"
        assert react_res["reactivated_accounts_count"] == 1

        # Verify DB state: user active, account active
        with db_conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT status FROM users WHERE user_id = %s;", (test_uid,))
            assert cur.fetchone()["status"] == "ACTIVE"

            cur.execute("SELECT status FROM bank_accounts WHERE account_id = %s;", (test_acc_id,))
            assert cur.fetchone()["status"] == "ACTIVE"

    finally:
        with db_conn.cursor() as cur:
            cur.execute("DELETE FROM sessions WHERE user_id = %s;", (test_uid,))
            cur.execute("DELETE FROM bank_accounts WHERE user_id = %s;", (test_uid,))
            cur.execute("DELETE FROM users WHERE user_id = %s;", (test_uid,))
            db_conn.commit()

def test_admin_audit_inspector_live_db(admin_session):
    """Verifies audit log inspection, pagination, and filter against live PostgreSQL database."""
    admin_ctrl = AdminController()

    # Query logs
    result = admin_ctrl.get_audit_logs(admin_session, limit=10, offset=0)
    assert result["total_count"] >= 1
    assert len(result["audit_logs"]) >= 1
    assert "log_id" in result["audit_logs"][0]
    assert "target_table" in result["audit_logs"][0]

    # Query with table filter
    tbl_result = admin_ctrl.get_audit_logs(admin_session, table_filter="users", limit=5)
    for entry in tbl_result["audit_logs"]:
        assert entry["target_table"] == "users"

def test_admin_safe_configuration_inspector_live_db(admin_session):
    """CRITICAL SECURITY TEST: Verifies safe configuration inspection against live environment."""
    admin_ctrl = AdminController()

    cfg = admin_ctrl.get_system_configuration(admin_session)

    # 1. Approved operational settings present
    assert cfg["session_timeout_seconds"] > 0
    assert cfg["password_hashing_algorithm"] == "PBKDF2-HMAC-SHA256"
    assert cfg["password_hashing_iterations"] == 600000
    assert "PostgreSQL" in cfg["database_connection_target"]
    assert "REVOKE UPDATE, DELETE, TRUNCATE on audit_logs" in cfg["database_least_privilege"]

    # 2. Strict secret redaction verification
    forbidden_keys = ["DATABASE_PASSWORD", "ETP_JWT_SECRET", "ECDSA_PRIVATE_KEY", "REDIS_PASSWORD", "password_hash"]
    for k in forbidden_keys:
        assert k not in cfg, f"Critical leak: Secret '{k}' found in live config inspector!"

    # 3. Check serialized values for leaks
    serialized = json.dumps(cfg).lower()
    assert "password=" not in serialized
    assert "secret=" not in serialized

    # 4. Redacted fields explicitly documented
    assert "DATABASE_PASSWORD" in cfg["redacted_fields"]
    assert "ECDSA_PRIVATE_KEY" in cfg["redacted_fields"]
