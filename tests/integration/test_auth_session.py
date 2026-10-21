import sys
import os
import uuid
import pytest
import psycopg2
from datetime import datetime, timezone

# Add system_b_fintech to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../system_b_fintech")))
from app.config import get_db_url
from app.controllers.auth_controller import AuthController, SessionData
from app.utils.password_security import PasswordSecurity

@pytest.fixture
def auth_fixture():
    """Sets up a temporary test user and cleans up afterward."""
    conn = psycopg2.connect(get_db_url())
    test_user_id = str(uuid.uuid4())
    username = f"testuser_{test_user_id[:8]}"
    test_password = "CorrectHorseBatteryStaple123!"
    
    # Fast iterations for integration test speed
    password_hash = PasswordSecurity.hash_password(test_password, iterations=10000)
    
    with conn.cursor() as cur:
        # Ensure role R1 exists
        cur.execute("INSERT INTO roles (role_id, role_name) VALUES ('R1', 'Customer') ON CONFLICT DO NOTHING;")
        cur.execute("""
            INSERT INTO users (user_id, username, password_hash, role_id, status)
            VALUES (%s, %s, %s, 'R1', 'ACTIVE');
        """, (test_user_id, username, password_hash))
        conn.commit()

    auth = AuthController()
    
    yield {
        "auth": auth,
        "user_id": test_user_id,
        "username": username,
        "password": test_password
    }

    # Teardown: Clean up test sessions and test user
    with conn.cursor() as cur:
        cur.execute("DELETE FROM sessions WHERE user_id = %s;", (test_user_id,))
        cur.execute("DELETE FROM users WHERE user_id = %s;", (test_user_id,))
        conn.commit()
    conn.close()

def test_login_success_and_session_issuance(auth_fixture):
    auth = auth_fixture["auth"]
    username = auth_fixture["username"]
    password = auth_fixture["password"]

    success, session, msg = auth.authenticate(username, password, client_ip="192.168.1.50")
    assert success is True
    assert session is not None
    assert session.username == username
    assert session.ip_address == "192.168.1.50"
    assert session.session_id.startswith("SESS-")
    assert len(session.session_id) > 20

    # Verify session is persisted in PostgreSQL
    conn = psycopg2.connect(get_db_url())
    with conn.cursor() as cur:
        cur.execute("SELECT status, ip_address FROM sessions WHERE session_id = %s;", (session.session_id,))
        row = cur.fetchone()
        assert row is not None
        assert row[0] == "ACTIVE"
        assert row[1] == "192.168.1.50"
    conn.close()

def test_login_invalid_password(auth_fixture):
    auth = auth_fixture["auth"]
    username = auth_fixture["username"]

    success, session, msg = auth.authenticate(username, "WrongPassword123!")
    assert success is False
    assert session is None
    assert "Invalid username or password" in msg

def test_login_nonexistent_user(auth_fixture):
    auth = auth_fixture["auth"]
    success, session, msg = auth.authenticate("nonexistent_user_999", "AnyPassword!")
    assert success is False
    assert session is None
    assert "Invalid username or password" in msg

def test_session_validation_and_lifecycle(auth_fixture):
    auth = auth_fixture["auth"]
    username = auth_fixture["username"]
    password = auth_fixture["password"]

    success, session, _ = auth.authenticate(username, password)
    assert success is True

    # Validate active session
    valid, session_data, msg = auth.validate_session(session.session_id)
    assert valid is True
    assert session_data.user_id == auth_fixture["user_id"]

    # Logout
    logout_ok = auth.logout(session.session_id)
    assert logout_ok is True

    # Validate logged out session
    valid, _, msg = auth.validate_session(session.session_id)
    assert valid is False
    assert "logged_out" in msg.lower()

def test_session_revocation(auth_fixture):
    auth = auth_fixture["auth"]
    username = auth_fixture["username"]
    password = auth_fixture["password"]

    success, session, _ = auth.authenticate(username, password)
    assert success is True

    # Revoke session
    revoke_ok = auth.revoke_session(session.session_id)
    assert revoke_ok is True

    # Validating revoked session returns False
    valid, _, msg = auth.validate_session(session.session_id)
    assert valid is False
    assert "revoked" in msg.lower()

def test_session_expiry(auth_fixture):
    # AuthController with 0-second timeout to simulate expired session
    short_auth = AuthController(session_timeout_seconds=0)
    username = auth_fixture["username"]
    password = auth_fixture["password"]

    success, session, _ = short_auth.authenticate(username, password)
    assert success is True

    # Validate should immediately detect expiry
    valid, _, msg = short_auth.validate_session(session.session_id)
    assert valid is False
    assert "expired" in msg.lower()

    # Verify database status is set to EXPIRED
    conn = psycopg2.connect(get_db_url())
    with conn.cursor() as cur:
        cur.execute("SELECT status, logout_time FROM sessions WHERE session_id = %s;", (session.session_id,))
        row = cur.fetchone()
        assert row[0] == "EXPIRED"
        assert row[1] is not None
    conn.close()
