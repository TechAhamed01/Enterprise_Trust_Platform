import sys
import os
import pytest
import psycopg2
from psycopg2.extras import RealDictCursor

# Add paths
root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
sys.path.insert(0, os.path.join(root_dir, "system_b_fintech"))
sys.path.insert(0, os.path.join(root_dir, "scripts"))

from app.config import get_db_url
from app.controllers.auth_controller import AuthController
from app.utils.password_security import PasswordSecurity
from seed_fintech_data import seed_database, get_demo_credentials, check_environment_guard

@pytest.fixture
def session_tracker():
    """
    Tracks session IDs created during test execution and guarantees their cleanup
    on fixture teardown to prevent persistent test artifacts in the database.
    """
    created_sessions = []
    yield created_sessions
    
    # Teardown: Delete ONLY the exact session IDs created during this test
    if created_sessions:
        conn = psycopg2.connect(get_db_url())
        with conn.cursor() as cur:
            cur.execute("DELETE FROM sessions WHERE session_id = ANY(%s);", (created_sessions,))
            conn.commit()
        conn.close()

def test_seed_production_guard():
    """Verify seed engine immediately aborts if APP_ENV indicates production or staging."""
    old_env = os.environ.get("APP_ENV")
    try:
        for blocked_env in ["production", "prod", "live", "staging", "PRODUCTION"]:
            os.environ["APP_ENV"] = blocked_env
            with pytest.raises(RuntimeError) as exc_info:
                check_environment_guard()
            assert "CRITICAL SAFETY VIOLATION" in str(exc_info.value)
    finally:
        if old_env is not None:
            os.environ["APP_ENV"] = old_env
        else:
            os.environ.pop("APP_ENV", None)

def test_seed_first_run_and_data_integrity():
    """Verify first run populates all entities, updates legacy hashes, and respects role-tier passwords."""
    # Capture balances before seed
    conn = psycopg2.connect(get_db_url())
    with conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT account_id, balance FROM bank_accounts WHERE account_id IN ('ACC1023', 'ACC2045');")
        initial_balances = {r["account_id"]: float(r["balance"]) for r in cur.fetchall()}
    conn.close()

    # Run seed
    counts = seed_database()

    # Verify balances were NOT altered
    conn = psycopg2.connect(get_db_url())
    with conn.cursor(cursor_factory=RealDictCursor) as cur:
        cur.execute("SELECT account_id, balance FROM bank_accounts WHERE account_id IN ('ACC1023', 'ACC2045');")
        post_balances = {r["account_id"]: float(r["balance"]) for r in cur.fetchall()}
        assert initial_balances == post_balances, "Seed must not alter existing account balances!"

        # Verify all synthetic users exist with valid PBKDF2 hashes for their role tier
        creds = get_demo_credentials()
        user_expected_passwords = {
            "admin": creds["admin"],
            "ops_sarah": creds["ops"],
            "analyst": creds["compliance"],
            "alice": creds["customer"],
            "bob": creds["customer"],
            "charlie": creds["customer"],
            "david_flagged": creds["customer"]
        }

        cur.execute("SELECT username, password_hash, role_id, status FROM users;")
        users = {r["username"]: r for r in cur.fetchall()}
        for u, expected_pwd in user_expected_passwords.items():
            assert u in users, f"User '{u}' missing after seed"
            assert users[u]["status"] == "ACTIVE"
            assert users[u]["password_hash"].startswith("v1:pbkdf2:sha256:")
            assert PasswordSecurity.verify_password(expected_pwd, users[u]["password_hash"]) is True

        # Verify roles exist
        cur.execute("SELECT role_id, role_name, permissions FROM roles;")
        roles = {r["role_id"]: r for r in cur.fetchall()}
        assert "R1" in roles or "ROLE_CUSTOMER" in roles
        assert "ROLE_ADMIN" in roles
        assert "ROLE_OPERATIONS" in roles
        assert "ROLE_COMPLIANCE" in roles

        # Verify entity row counts are non-zero across all modules
        table_checks = [
            "user_profiles", "kyc_records", "bank_accounts", "wallets",
            "beneficiaries", "cards", "loans", "investments", "sip_records",
            "bill_payments", "notifications", "budgets", "support_tickets", "fraud_alerts"
        ]
        for tbl in table_checks:
            cur.execute(f"SELECT count(*) FROM {tbl};")
            count = cur.fetchone()["count"]
            assert count > 0, f"Table '{tbl}' should have seeded rows, found 0."
    conn.close()

def test_seed_second_run_is_idempotent():
    """Verify second run creates 0 duplicate records and does not change balances."""
    # Capture table row counts before second run
    conn = psycopg2.connect(get_db_url())
    tables = [
        "roles", "users", "user_profiles", "kyc_records", "bank_accounts",
        "wallets", "beneficiaries", "cards", "loans", "investments",
        "sip_records", "bill_payments", "notifications", "budgets",
        "support_tickets", "fraud_alerts"
    ]
    pre_counts = {}
    with conn.cursor(cursor_factory=RealDictCursor) as cur:
        for t in tables:
            cur.execute(f"SELECT count(*) FROM {t};")
            pre_counts[t] = cur.fetchone()["count"]
        cur.execute("SELECT account_id, balance FROM bank_accounts WHERE account_id IN ('ACC1023', 'ACC2045');")
        pre_balances = {r["account_id"]: float(r["balance"]) for r in cur.fetchall()}
    conn.close()

    # Second execution of seed script
    inserted_counts = seed_database()

    # All inserted counts must be 0
    for entity, added in inserted_counts.items():
        assert added == 0, f"Second seed run added {added} records to '{entity}' instead of 0."

    # Verify table row counts and balances are 100% identical
    conn = psycopg2.connect(get_db_url())
    with conn.cursor(cursor_factory=RealDictCursor) as cur:
        for t in tables:
            cur.execute(f"SELECT count(*) FROM {t};")
            post_count = cur.fetchone()["count"]
            assert pre_counts[t] == post_count, f"Table '{t}' count changed from {pre_counts[t]} to {post_count}"

        cur.execute("SELECT account_id, balance FROM bank_accounts WHERE account_id IN ('ACC1023', 'ACC2045');")
        post_balances = {r["account_id"]: float(r["balance"]) for r in cur.fetchall()}
        assert pre_balances == post_balances, "Balances changed on second seed run!"
    conn.close()

def test_seeded_personas_authentication_and_rbac(session_tracker):
    """
    Verify all seeded personas authenticate with distinct role-tier credentials,
    confirm credential separation, and clean up test sessions.
    """
    auth = AuthController()
    creds = get_demo_credentials()

    # 1. Credential separation: Administrator cannot use customer password
    bad_admin, _, _ = auth.authenticate("admin", creds["customer"])
    assert bad_admin is False, "Admin must NOT be authenticable with customer password"

    # Alice cannot use admin password
    bad_alice, _, _ = auth.authenticate("alice", creds["admin"])
    assert bad_alice is False, "Customer must NOT be authenticable with admin password"

    # 2. Customer: Alice
    ok, alice_session, _ = auth.authenticate("alice", creds["customer"])
    assert ok is True
    session_tracker.append(alice_session.session_id)
    assert alice_session.role_name == "Customer"
    assert auth.has_permission(alice_session, "transfer:create:own") is True
    assert auth.has_permission(alice_session, "user:manage") is False

    # 3. Administrator: Admin
    ok, admin_session, _ = auth.authenticate("admin", creds["admin"])
    assert ok is True
    session_tracker.append(admin_session.session_id)
    assert admin_session.role_name == "Administrator"
    assert auth.has_permission(admin_session, "user:manage") is True
    assert auth.has_permission(admin_session, "audit:read") is True

    # 4. Operations: ops_sarah
    ok, ops_session, _ = auth.authenticate("ops_sarah", creds["ops"])
    assert ok is True
    session_tracker.append(ops_session.session_id)
    assert ops_session.role_name == "Operations"
    assert auth.has_permission(ops_session, "kyc:verify") is True
    assert auth.has_permission(ops_session, "user:manage") is False

    # 5. Compliance: analyst
    ok, analyst_session, _ = auth.authenticate("analyst", creds["compliance"])
    assert ok is True
    session_tracker.append(analyst_session.session_id)
    assert analyst_session.role_name == "Compliance"
    assert auth.has_permission(analyst_session, "aml:read") is True
    assert auth.has_permission(analyst_session, "kyc:verify") is False

    # 6. Ownership Boundary Enforcement
    ok, bob_session, _ = auth.authenticate("bob", creds["customer"])
    assert ok is True
    session_tracker.append(bob_session.session_id)

    # Alice accessing Bob's user_id: blocked
    with pytest.raises(PermissionError):
        auth.enforce_ownership(alice_session, bob_session.user_id)

    # Bob accessing his own user_id: permitted
    auth.enforce_ownership(bob_session, bob_session.user_id)

    # Admin accessing Bob's user_id with override: permitted
    auth.enforce_ownership(admin_session, bob_session.user_id, allow_admin_override=True)

    # Clean up test sessions via logout (session_tracker fixture will delete rows on teardown)
    auth.logout(alice_session.session_id)
    auth.logout(admin_session.session_id)
    auth.logout(ops_session.session_id)
    auth.logout(analyst_session.session_id)
    auth.logout(bob_session.session_id)
