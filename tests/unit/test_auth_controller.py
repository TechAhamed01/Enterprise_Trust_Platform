import pytest
import sys
import os
from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../system_b_fintech")))
from app.controllers.auth_controller import AuthController, SessionData

def test_session_data_dataclass():
    session = SessionData(
        session_id="SESS-TEST-101",
        user_id="user-uuid-1",
        username="alice",
        role_id="ROLE_CUSTOMER",
        role_name="Customer",
        permissions=["account:read:own", "transfer:create:own"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )
    assert session.username == "alice"
    assert "account:read:own" in session.permissions

def test_role_and_permission_enforcement():
    auth = AuthController(db_adapter=None, audit_logger=None)

    customer_session = SessionData(
        session_id="SESS-CUST",
        user_id="cust-uuid-1",
        username="alice",
        role_id="ROLE_CUSTOMER",
        role_name="Customer",
        permissions=["profile:read:own", "transfer:create:own"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

    admin_session = SessionData(
        session_id="SESS-ADMIN",
        user_id="admin-uuid-1",
        username="admin",
        role_id="ROLE_ADMIN",
        role_name="Administrator",
        permissions=["admin:all"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

    # Customer permission check
    assert auth.has_permission(customer_session, "transfer:create:own") is True
    assert auth.has_permission(customer_session, "user:manage") is False

    # Customer require_permission
    auth.require_permission(customer_session, "transfer:create:own")
    with pytest.raises(PermissionError) as exc_info:
        auth.require_permission(customer_session, "user:manage")
    assert "Missing required permission" in str(exc_info.value)

    # Admin has wildcard permission access
    assert auth.has_permission(admin_session, "user:manage") is True
    assert auth.has_permission(admin_session, "any:arbitrary:perm") is True

def test_role_enforcement():
    auth = AuthController(db_adapter=None, audit_logger=None)

    customer_session = SessionData(
        session_id="SESS-CUST",
        user_id="cust-uuid-1",
        username="alice",
        role_id="ROLE_CUSTOMER",
        role_name="Customer",
        permissions=[],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

    # Authorized role check
    assert auth.has_role(customer_session, ["ROLE_CUSTOMER", "Customer"]) is True
    assert auth.has_role(customer_session, ["ROLE_ADMIN", "Administrator"]) is False

    auth.require_role(customer_session, ["Customer"])
    with pytest.raises(PermissionError) as exc_info:
        auth.require_role(customer_session, ["Administrator", "ROLE_ADMIN"])
    assert "not authorized" in str(exc_info.value)

def test_ownership_enforcement():
    auth = AuthController(db_adapter=None, audit_logger=None)

    alice_session = SessionData(
        session_id="SESS-ALICE",
        user_id="uuid-alice",
        username="alice",
        role_id="ROLE_CUSTOMER",
        role_name="Customer",
        permissions=[],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

    admin_session = SessionData(
        session_id="SESS-ADMIN",
        user_id="uuid-admin",
        username="admin",
        role_id="ROLE_ADMIN",
        role_name="Administrator",
        permissions=[],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

    # Alice accessing her own resource: allowed
    auth.enforce_ownership(alice_session, "uuid-alice")

    # Alice accessing Bob's resource: strictly blocked
    with pytest.raises(PermissionError) as exc_info:
        auth.enforce_ownership(alice_session, "uuid-bob")
    assert "belonging to another customer" in str(exc_info.value)

    # Administrator accessing Bob's resource with override: allowed
    auth.enforce_ownership(admin_session, "uuid-bob", allow_admin_override=True)

    # Administrator accessing Bob's resource without override: blocked
    with pytest.raises(PermissionError):
        auth.enforce_ownership(admin_session, "uuid-bob", allow_admin_override=False)

def test_session_timeout_configuration_from_env_and_arg(monkeypatch):
    # 1. Default timeout is 43200 (12 hours)
    monkeypatch.delenv("ETP_SESSION_TIMEOUT_SECONDS", raising=False)
    auth_default = AuthController(db_adapter=None, audit_logger=None)
    assert auth_default.session_timeout_seconds == 43200

    # 2. Constructor argument override
    auth_arg = AuthController(db_adapter=None, audit_logger=None, session_timeout_seconds=3600)
    assert auth_arg.session_timeout_seconds == 3600

    # 3. Environment variable override
    monkeypatch.setenv("ETP_SESSION_TIMEOUT_SECONDS", "7200")
    auth_env = AuthController(db_adapter=None, audit_logger=None)
    assert auth_env.session_timeout_seconds == 7200

def test_sweep_expired_sessions_with_mock_db():
    mock_db = MagicMock()
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_db.get_connection.return_value.__enter__.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur
    mock_cur.rowcount = 5

    auth = AuthController(db_adapter=mock_db, audit_logger=None, session_timeout_seconds=1800)
    swept = auth.sweep_expired_sessions()

    assert swept == 5
    assert mock_cur.execute.called
    sql, params = mock_cur.execute.call_args[0]
    assert "UPDATE sessions" in sql
    assert "SET status = 'EXPIRED'" in sql
    assert "WHERE status = 'ACTIVE' AND login_time < %s" in sql
    assert isinstance(params[0], datetime)
    assert mock_conn.commit.called

def test_sweep_expired_sessions_custom_timeout():
    mock_db = MagicMock()
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_db.get_connection.return_value.__enter__.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur
    mock_cur.rowcount = 2

    auth = AuthController(db_adapter=mock_db, audit_logger=None, session_timeout_seconds=28800)
    swept = auth.sweep_expired_sessions(timeout_seconds=300)

    assert swept == 2
    sql, params = mock_cur.execute.call_args[0]
    cutoff = params[0]
    expected_cutoff_approx = datetime.now(timezone.utc) - timedelta(seconds=300)
    assert abs((cutoff - expected_cutoff_approx).total_seconds()) < 5

def test_sweep_expired_sessions_handles_db_error():
    mock_db = MagicMock()
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_db.get_connection.return_value.__enter__.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur
    mock_cur.execute.side_effect = RuntimeError("Database connection timeout")

    auth = AuthController(db_adapter=mock_db, audit_logger=None)
    with pytest.raises(RuntimeError) as exc_info:
        auth.sweep_expired_sessions()
    assert "Database connection timeout" in str(exc_info.value)
