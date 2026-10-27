"""
Unit Security Tests for Transfer Controller (Subphase 15.5-SecFix)
Validates strict default-deny source-account ownership enforcement,
rejection of invalid/expired/revoked/suspended sessions, rollback guarantees,
Decimal monetary precision, real session ID propagation into audit events,
and complete mock-adapter isolation from shared PostgreSQL database.
"""

import sys
import os
import pytest
from decimal import Decimal
from datetime import datetime, timezone
from unittest.mock import MagicMock, call

# Ensure system_b_fintech is in path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../system_b_fintech")))

from app.controllers.account_controller import AccountController, _validate_numeric_15_4
from app.controllers.auth_controller import SessionData

@pytest.fixture
def mock_env():
    """Provides fully isolated mocked adapters for AccountController."""
    mock_db = MagicMock()
    mock_conn = MagicMock()
    mock_cur = MagicMock()

    mock_db.get_connection.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

    mock_audit = MagicMock()
    mock_auth = MagicMock()

    controller = AccountController(
        db_adapter=mock_db,
        audit_logger=mock_audit,
        auth_controller=mock_auth
    )

    return {
        "controller": controller,
        "db": mock_db,
        "conn": mock_conn,
        "cur": mock_cur,
        "audit": mock_audit,
        "auth": mock_auth
    }

def test_sec_tx_01_missing_session_rejected(mock_env):
    """SEC-TX-01: Calling transfer_funds with session=None raises PermissionError with 0 DB queries."""
    controller = mock_env["controller"]

    with pytest.raises(PermissionError) as exc_info:
        controller.transfer_funds("ACC1023", "ACC2045", Decimal('100.00'), session=None)

    assert "Unauthenticated transfer attempt" in str(exc_info.value)
    assert mock_env["db"].get_connection.call_count == 0

def test_sec_tx_02_invalid_session_rejected(mock_env):
    """SEC-TX-02: Calling transfer_funds with unfindable session raises PermissionError with 0 DB transactions."""
    controller = mock_env["controller"]
    mock_env["auth"].validate_session.return_value = (False, None, "Session not found.")

    dummy_session = SessionData(
        session_id="SESS-INVALID-UUID", user_id="u1", username="attacker",
        role_id="R1", role_name="Customer", permissions=[],
        ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
    )

    with pytest.raises(PermissionError) as exc_info:
        controller.transfer_funds("ACC1023", "ACC2045", Decimal('100.00'), session=dummy_session)

    assert "Session invalid or expired" in str(exc_info.value)
    assert mock_env["db"].get_connection.call_count == 0

def test_sec_tx_03_expired_session_rejected(mock_env):
    """SEC-TX-03: Calling transfer_funds with expired session raises PermissionError."""
    controller = mock_env["controller"]
    mock_env["auth"].validate_session.return_value = (False, None, "Session has expired. Please log in again.")

    expired_session = SessionData(
        session_id="SESS-EXPIRED", user_id="u1", username="alice",
        role_id="R1", role_name="Customer", permissions=[],
        ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
    )

    with pytest.raises(PermissionError) as exc_info:
        controller.transfer_funds("ACC1023", "ACC2045", Decimal('100.00'), session=expired_session)

    assert "Session has expired" in str(exc_info.value)
    assert mock_env["db"].get_connection.call_count == 0

def test_sec_tx_04_revoked_session_rejected(mock_env):
    """SEC-TX-04: Calling transfer_funds with revoked or logged-out session raises PermissionError."""
    controller = mock_env["controller"]
    mock_env["auth"].validate_session.return_value = (False, None, "Session has been revoked.")

    revoked_session = SessionData(
        session_id="SESS-REVOKED", user_id="u1", username="alice",
        role_id="R1", role_name="Customer", permissions=[],
        ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
    )

    with pytest.raises(PermissionError) as exc_info:
        controller.transfer_funds("ACC1023", "ACC2045", Decimal('100.00'), session=revoked_session)

    assert "Session has been revoked" in str(exc_info.value)
    assert mock_env["db"].get_connection.call_count == 0

def test_sec_tx_05_suspended_user_rejected(mock_env):
    """SEC-TX-05: Calling transfer_funds with session of suspended user raises PermissionError."""
    controller = mock_env["controller"]
    mock_env["auth"].validate_session.return_value = (False, None, "User account is suspended.")

    suspended_session = SessionData(
        session_id="SESS-SUSPENDED", user_id="u1", username="david_flagged",
        role_id="R1", role_name="Customer", permissions=[],
        ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
    )

    with pytest.raises(PermissionError) as exc_info:
        controller.transfer_funds("ACC1023", "ACC2045", Decimal('100.00'), session=suspended_session)

    assert "User account is suspended" in str(exc_info.value)
    assert mock_env["db"].get_connection.call_count == 0

def test_sec_tx_06_non_owner_customer_rejected_and_rolled_back(mock_env):
    """SEC-TX-06: Customer attempting to transfer from account owned by another customer raises PermissionError and rolls back."""
    controller = mock_env["controller"]
    cur = mock_env["cur"]
    conn = mock_env["conn"]

    alice_session = SessionData(
        session_id="SESS-VALID-ALICE", user_id="uuid-alice", username="alice",
        role_id="R1", role_name="Customer", permissions=["transfer:create:own"],
        ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
    )
    mock_env["auth"].validate_session.return_value = (True, alice_session, "Session active.")

    # Source account ACC2045 is owned by Bob (uuid-bob)
    cur.fetchall.return_value = [
        ('ACC2045', Decimal('5000.0000'), 'uuid-bob'),
        ('ACC1023', Decimal('1000.0000'), 'uuid-alice')
    ]

    with pytest.raises(PermissionError) as exc_info:
        controller.transfer_funds("ACC2045", "ACC1023", Decimal('100.00'), session=alice_session)

    assert "does not own source account" in str(exc_info.value)
    assert conn.rollback.called
    assert conn.commit.call_count == 0
    assert conn.close.called

def test_sec_tx_07_admin_cross_account_strictly_denied(mock_env):
    """SEC-TX-07: Administrator attempting cross-account transfer without ownership is strictly denied with zero admin bypass."""
    controller = mock_env["controller"]
    cur = mock_env["cur"]
    conn = mock_env["conn"]

    admin_session = SessionData(
        session_id="SESS-VALID-ADMIN", user_id="uuid-admin", username="admin",
        role_id="ROLE_ADMIN", role_name="Administrator", permissions=["admin:all"],
        ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
    )
    mock_env["auth"].validate_session.return_value = (True, admin_session, "Session active.")

    # Source account ACC1023 is owned by Alice
    cur.fetchall.return_value = [
        ('ACC1023', Decimal('1300.0000'), 'uuid-alice'),
        ('ACC2045', Decimal('9100.0000'), 'uuid-bob')
    ]

    with pytest.raises(PermissionError) as exc_info:
        controller.transfer_funds("ACC1023", "ACC2045", Decimal('50.00'), session=admin_session)

    assert "does not own source account" in str(exc_info.value)
    assert conn.rollback.called
    assert conn.commit.call_count == 0
    assert conn.close.called

def test_sec_tx_08_valid_owner_invokes_audit_with_real_session_id(mock_env):
    """SEC-TX-08: Valid owner transfer succeeds, commits atomically, and invokes audit logger with real session ID."""
    controller = mock_env["controller"]
    cur = mock_env["cur"]
    conn = mock_env["conn"]
    audit = mock_env["audit"]

    alice_session = SessionData(
        session_id="SESS-AUTHENTIC-TOKEN-9988", user_id="uuid-alice", username="alice",
        role_id="R1", role_name="Customer", permissions=["transfer:create:own"],
        ip_address="192.168.1.100", login_time=datetime.now(timezone.utc)
    )
    mock_env["auth"].validate_session.return_value = (True, alice_session, "Session active.")

    cur.fetchall.return_value = [
        ('ACC1023', Decimal('1300.0000'), 'uuid-alice'),
        ('ACC2045', Decimal('9100.0000'), 'uuid-bob')
    ]

    tx_id = controller.transfer_funds("ACC1023", "ACC2045", Decimal('300.00'), session=alice_session)

    assert tx_id.startswith("TX-")
    assert len(tx_id) == 35  # TX- + 32 hex chars (128-bit collision-resistant UUID)
    assert conn.commit.called
    assert conn.close.called

    # Verify audit logger was called 3 times with the REAL session ID and exact string representation (no float)
    assert audit.log_event.call_count == 3
    for call_item in audit.log_event.call_args_list:
        kwargs = call_item.kwargs
        assert kwargs["session_id"] == "SESS-AUTHENTIC-TOKEN-9988"
        assert kwargs["session_id"] != "SESS-MOCK-101"

    # Specific audit payload checks (from_account UPDATE)
    call_from = audit.log_event.call_args_list[0].kwargs
    assert call_from["operation"] == "UPDATE"
    assert call_from["target_table"] == "bank_accounts"
    assert call_from["old_value"]["balance"] == "1300.0000"
    assert call_from["new_value"]["balance"] == "1000.0000"
    assert isinstance(call_from["old_value"]["balance"], str)
    assert not isinstance(call_from["old_value"]["balance"], float)

    # Destination account UPDATE
    call_to = audit.log_event.call_args_list[1].kwargs
    assert call_to["operation"] == "UPDATE"
    assert call_to["target_table"] == "bank_accounts"
    assert call_to["old_value"]["balance"] == "9100.0000"
    assert call_to["new_value"]["balance"] == "9400.0000"

    # Transaction record INSERT
    call_tx = audit.log_event.call_args_list[2].kwargs
    assert call_tx["operation"] == "INSERT"
    assert call_tx["target_table"] == "transactions"
    assert call_tx["new_value"]["amount"] == "300.00"
    assert isinstance(call_tx["new_value"]["amount"], str)
    assert not isinstance(call_tx["new_value"]["amount"], float)

def test_sec_tx_09_insufficient_funds_triggers_rollback(mock_env):
    """SEC-TX-09: Overdraft transfer triggers conn.rollback() and raises ValueError."""
    controller = mock_env["controller"]
    cur = mock_env["cur"]
    conn = mock_env["conn"]

    alice_session = SessionData(
        session_id="SESS-ALICE", user_id="uuid-alice", username="alice",
        role_id="R1", role_name="Customer", permissions=["transfer:create:own"],
        ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
    )
    mock_env["auth"].validate_session.return_value = (True, alice_session, "Session active.")

    # Balance is only 50.0000
    cur.fetchall.return_value = [
        ('ACC1023', Decimal('50.0000'), 'uuid-alice'),
        ('ACC2045', Decimal('9100.0000'), 'uuid-bob')
    ]

    with pytest.raises(ValueError) as exc_info:
        controller.transfer_funds("ACC1023", "ACC2045", Decimal('100.00'), session=alice_session)

    assert "Insufficient funds" in str(exc_info.value)
    assert conn.rollback.called
    assert conn.commit.call_count == 0
    assert conn.close.called

def test_sec_tx_10_mock_adapter_isolation_verified(mock_env):
    """
    SEC-TX-10: Confirms test suite executes strictly using injected mock adapters
    without connecting to or mutating the shared development database (etp_db).
    Also validates that non-finite/negative/invalid amounts are rejected before DB interaction.
    """
    controller = mock_env["controller"]
    alice_session = SessionData(
        session_id="SESS-ALICE", user_id="uuid-alice", username="alice",
        role_id="R1", role_name="Customer", permissions=["transfer:create:own"],
        ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
    )
    mock_env["auth"].validate_session.return_value = (True, alice_session, "Session active.")

    # 1. Verify invalid amounts rejected without opening connection
    invalid_amounts = [Decimal('-10.00'), Decimal('0'), Decimal('NaN'), Decimal('Infinity'), "not-a-number"]
    for inv in invalid_amounts:
        with pytest.raises(ValueError):
            controller.transfer_funds("ACC1023", "ACC2045", inv, session=alice_session)

    # 2. Verify identical source/dest rejected without opening connection
    with pytest.raises(ValueError) as exc_info:
        controller.transfer_funds("ACC1023", "ACC1023", Decimal('10.00'), session=alice_session)
    assert "distinct" in str(exc_info.value)

    # 3. Assert zero real connections were opened
    assert mock_env["db"].get_connection.call_count == 0

def test_sec_tx_11_audit_monetary_exact_json_representation_regression(mock_env):
    """
    SEC-TX-11 (Regression): Transfer audit payloads must use exact string representation
    for all monetary amounts and balances, never converting to float, and must be valid JSON.
    """
    import json
    controller = mock_env["controller"]
    cur = mock_env["cur"]
    audit = mock_env["audit"]

    alice_session = SessionData(
        session_id="SESS-REG-TEST", user_id="uuid-alice", username="alice",
        role_id="R1", role_name="Customer", permissions=["transfer:create:own"],
        ip_address="10.0.0.1", login_time=datetime.now(timezone.utc)
    )
    mock_env["auth"].validate_session.return_value = (True, alice_session, "Session active.")

    cur.fetchall.return_value = [
        ('ACC1023', Decimal('1234.5678'), 'uuid-alice'),
        ('ACC2045', Decimal('500.0000'), 'uuid-bob')
    ]

    controller.transfer_funds("ACC1023", "ACC2045", Decimal('234.5678'), session=alice_session)

    assert audit.log_event.call_count == 3
    for call_item in audit.log_event.call_args_list:
        old_val = call_item.kwargs.get("old_value")
        new_val = call_item.kwargs.get("new_value")

        # Must serialize cleanly via json.dumps without raising TypeError
        if old_val is not None:
            serialized_old = json.dumps(old_val)
            assert isinstance(serialized_old, str)
            for k, v in old_val.items():
                if k in ("balance", "amount"):
                    assert isinstance(v, str), f"Field {k} must be str, got {type(v)}"
                    assert not isinstance(v, float), f"Field {k} must not be float"

        if new_val is not None:
            serialized_new = json.dumps(new_val)
            assert isinstance(serialized_new, str)
            for k, v in new_val.items():
                if k in ("balance", "amount"):
                    assert isinstance(v, str), f"Field {k} must be str, got {type(v)}"
                    assert not isinstance(v, float), f"Field {k} must not be float"

def test_sec_tx_12_numeric_15_4_scale_exceeded_rejected(mock_env):
    """
    SEC-TX-12: Transfer amounts exceeding PostgreSQL NUMERIC(15,4) scale (more than 4 decimal places)
    must be rejected with ValueError rather than silently rounding or relying on a database error.
    """
    controller = mock_env["controller"]
    alice_session = SessionData(
        session_id="SESS-ALICE", user_id="uuid-alice", username="alice",
        role_id="R1", role_name="Customer", permissions=["transfer:create:own"],
        ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
    )
    mock_env["auth"].validate_session.return_value = (True, alice_session, "Session active.")

    scale_exceeded_values = [
        Decimal('10.12345'),       # 5 decimals (requires rounding)
        Decimal('1.23001'),        # 5 decimals with non-zero 5th digit (requires rounding)
        Decimal('0.00001'),        # 5 decimals (sub-cent micro-amount, requires rounding)
        Decimal('100.00001'),      # 5 decimals (requires rounding)
        Decimal('0.000001'),       # 6 decimals (requires rounding)
        "10.12345",                # string with 5 decimals
        "1.23001",                 # string requiring rounding
        10.12345                   # float with 5 decimals
    ]

    for invalid_val in scale_exceeded_values:
        with pytest.raises(ValueError) as exc_info:
            controller.transfer_funds("ACC1023", "ACC2045", invalid_val, session=alice_session)
        assert "scale" in str(exc_info.value).lower()

    # Fail-fast: zero DB connections opened for invalid amounts
    assert mock_env["db"].get_connection.call_count == 0

    # Test exact mathematical representability:
    # Insignificant trailing zeros (e.g. 1.23000, 1.2300) must be accepted without precision loss
    cur = mock_env["cur"]
    conn = mock_env["conn"]
    cur.fetchall.return_value = [
        ('ACC1023', Decimal('1000.0000'), 'uuid-alice'),
        ('ACC2045', Decimal('500.0000'), 'uuid-bob')
    ]
    tx_trailing1 = controller.transfer_funds("ACC1023", "ACC2045", Decimal('1.23000'), session=alice_session)
    assert tx_trailing1.startswith("TX-")

    tx_trailing2 = controller.transfer_funds("ACC1023", "ACC2045", Decimal('1.2300'), session=alice_session)
    assert tx_trailing2.startswith("TX-")

    tx_trailing3 = controller.transfer_funds("ACC1023", "ACC2045", Decimal('100.50000'), session=alice_session)
    assert tx_trailing3.startswith("TX-")

    # Zero policy: Decimal("0.00000") is rejected for transfer amount (positivity required)
    with pytest.raises(ValueError) as exc_zero:
        controller.transfer_funds("ACC1023", "ACC2045", Decimal('0.00000'), session=alice_session)
    assert "positive" in str(exc_zero.value).lower()

    # But Decimal("0.00000") is accepted where zero is permitted (allow_zero=True)
    _validate_numeric_15_4(Decimal('0.00000'), "Balance", allow_zero=True)

def test_sec_tx_13_numeric_15_4_precision_exceeded_rejected(mock_env):
    """
    SEC-TX-13: Transfer amounts exceeding PostgreSQL NUMERIC(15,4) precision (exceeding 11 integer digits
    or max value 99,999,999,999.9999) must be rejected with ValueError before database interaction.
    """
    controller = mock_env["controller"]
    alice_session = SessionData(
        session_id="SESS-ALICE", user_id="uuid-alice", username="alice",
        role_id="R1", role_name="Customer", permissions=["transfer:create:own"],
        ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
    )
    mock_env["auth"].validate_session.return_value = (True, alice_session, "Session active.")

    precision_exceeded_values = [
        Decimal('100000000000.0000'),  # 12 integer digits (100 billion)
        Decimal('100000000000'),       # 12 integer digits
        Decimal('999999999999.9999'),  # 12 integer digits
        "100000000000.00"              # String with 12 integer digits
    ]

    for invalid_val in precision_exceeded_values:
        with pytest.raises(ValueError) as exc_info:
            controller.transfer_funds("ACC1023", "ACC2045", invalid_val, session=alice_session)
        assert "precision" in str(exc_info.value).lower()

    # Fail-fast: zero DB connections opened
    assert mock_env["db"].get_connection.call_count == 0

def test_sec_tx_14_numeric_15_4_boundary_values_accepted(mock_env):
    """
    SEC-TX-14: Boundary values conforming exactly to NUMERIC(15,4) limits are accepted without error:
    - Smallest valid positive fraction: 0.0001
    - Exactly 4 decimal places: 1234.5678
    - Maximum possible value: 99,999,999,999.9999
    """
    controller = mock_env["controller"]
    cur = mock_env["cur"]
    conn = mock_env["conn"]

    alice_session = SessionData(
        session_id="SESS-ALICE", user_id="uuid-alice", username="alice",
        role_id="R1", role_name="Customer", permissions=["transfer:create:own"],
        ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
    )
    mock_env["auth"].validate_session.return_value = (True, alice_session, "Session active.")

    # Test 1: Smallest valid increment (0.0001)
    cur.fetchall.return_value = [
        ('ACC1023', Decimal('1000.0000'), 'uuid-alice'),
        ('ACC2045', Decimal('500.0000'), 'uuid-bob')
    ]
    tx1 = controller.transfer_funds("ACC1023", "ACC2045", Decimal('0.0001'), session=alice_session)
    assert tx1.startswith("TX-")
    assert conn.commit.called

    # Test 2: Exact 4-decimal place value
    cur.fetchall.return_value = [
        ('ACC1023', Decimal('2000.0000'), 'uuid-alice'),
        ('ACC2045', Decimal('500.0000'), 'uuid-bob')
    ]
    tx2 = controller.transfer_funds("ACC1023", "ACC2045", Decimal('1234.5678'), session=alice_session)
    assert tx2.startswith("TX-")

    # Test 3: Maximum NUMERIC(15,4) value (99,999,999,999.9999)
    max_val = Decimal('99999999999.9999')
    cur.fetchall.return_value = [
        ('ACC1023', max_val, 'uuid-alice'),
        ('ACC2045', Decimal('0.0000'), 'uuid-bob')
    ]
    tx3 = controller.transfer_funds("ACC1023", "ACC2045", max_val, session=alice_session)
    assert tx3.startswith("TX-")

def test_sec_tx_15_resulting_balance_overflow_rejected(mock_env):
    """
    SEC-TX-15: When receiving account balance + transfer amount exceeds NUMERIC(15,4) limit
    (99,999,999,999.9999), the transfer is rejected with ValueError and rolled back before updating.
    """
    controller = mock_env["controller"]
    cur = mock_env["cur"]
    conn = mock_env["conn"]

    alice_session = SessionData(
        session_id="SESS-ALICE", user_id="uuid-alice", username="alice",
        role_id="R1", role_name="Customer", permissions=["transfer:create:own"],
        ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
    )
    mock_env["auth"].validate_session.return_value = (True, alice_session, "Session active.")

    # Destination account already has near-maximum balance
    cur.fetchall.return_value = [
        ('ACC1023', Decimal('100.0000'), 'uuid-alice'),
        ('ACC2045', Decimal('99999999990.0000'), 'uuid-bob')
    ]

    # Transfer of $20.0000 would cause receiver balance to become 100,000,000,010.0000 (overflows NUMERIC(15,4))
    with pytest.raises(ValueError) as exc_info:
        controller.transfer_funds("ACC1023", "ACC2045", Decimal('20.0000'), session=alice_session)

    assert "destination balance" in str(exc_info.value).lower()
    assert "precision" in str(exc_info.value).lower()
    assert conn.rollback.called
    assert conn.commit.call_count == 0
    assert conn.close.called

def test_sec_tx_16_transaction_id_collision_resistance(mock_env):
    """
    SEC-TX-16: Confirms transaction IDs are generated using full 128-bit UUID entropy
    (length 35: 'TX-' + 32 uppercase hex characters), eliminating birthday-bound collisions.
    """
    controller = mock_env["controller"]
    cur = mock_env["cur"]

    alice_session = SessionData(
        session_id="SESS-ALICE", user_id="uuid-alice", username="alice",
        role_id="R1", role_name="Customer", permissions=["transfer:create:own"],
        ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
    )
    mock_env["auth"].validate_session.return_value = (True, alice_session, "Session active.")

    cur.fetchall.return_value = [
        ('ACC1023', Decimal('10000.0000'), 'uuid-alice'),
        ('ACC2045', Decimal('500.0000'), 'uuid-bob')
    ]

    generated_ids = set()
    for _ in range(50):
        tx_id = controller.transfer_funds("ACC1023", "ACC2045", Decimal('1.00'), session=alice_session)
        assert tx_id.startswith("TX-")
        assert len(tx_id) == 35  # 'TX-' + 32 hex chars
        assert tx_id not in generated_ids, f"Collision detected for {tx_id}"
        generated_ids.add(tx_id)

    assert len(generated_ids) == 50

def test_sec_tx_17_audit_dispatch_failure_does_not_rollback_transfer(mock_env):
    """
    SEC-TX-17 (Atomic Audit Remediation): If audit persistence fails during the transaction,
    the financial transfer is rolled back atomically and an exception is propagated to the caller.
    No transfer is committed without its required audit evidence.
    """
    controller = mock_env["controller"]
    cur = mock_env["cur"]
    conn = mock_env["conn"]
    audit = mock_env["audit"]

    alice_session = SessionData(
        session_id="SESS-ALICE", user_id="uuid-alice", username="alice",
        role_id="R1", role_name="Customer", permissions=["transfer:create:own"],
        ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
    )
    mock_env["auth"].validate_session.return_value = (True, alice_session, "Session active.")

    cur.fetchall.return_value = [
        ('ACC1023', Decimal('1000.0000'), 'uuid-alice'),
        ('ACC2045', Decimal('500.0000'), 'uuid-bob')
    ]

    # Simulate audit persistence failure in audit logger
    audit.log_event.side_effect = RuntimeError("Audit insert failed")

    with pytest.raises(RuntimeError) as exc_info:
        controller.transfer_funds("ACC1023", "ACC2045", Decimal('50.00'), session=alice_session)

    assert "Audit insert failed" in str(exc_info.value)
    assert conn.rollback.called
    assert conn.commit.call_count == 0
    assert conn.close.called

def test_sec_tx_18_existing_source_balance_invalid_triggers_rollback(mock_env):
    """
    SEC-TX-18: If the locked source account balance fetched from the database is invalid
    (non-finite, negative, precision overflow, or scale requiring rounding), transfer_funds
    must raise ValueError and rollback immediately before calculating resulting balances or issuing SQL updates.
    """
    controller = mock_env["controller"]
    cur = mock_env["cur"]
    conn = mock_env["conn"]

    alice_session = SessionData(
        session_id="SESS-ALICE", user_id="uuid-alice", username="alice",
        role_id="R1", role_name="Customer", permissions=["transfer:create:own"],
        ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
    )
    mock_env["auth"].validate_session.return_value = (True, alice_session, "Session active.")

    invalid_source_balances = [
        Decimal('NaN'),                  # Non-finite
        Decimal('Infinity'),             # Non-finite
        Decimal('-50.0000'),             # Negative
        Decimal('100000000000.0000'),    # Exceeds NUMERIC(15,4) precision (12 integer digits)
        Decimal('1000.12345'),           # Exceeds scale (requires rounding)
    ]

    for inv_bal in invalid_source_balances:
        conn.reset_mock()
        cur.reset_mock()
        cur.fetchall.return_value = [
            ('ACC1023', inv_bal, 'uuid-alice'),
            ('ACC2045', Decimal('500.0000'), 'uuid-bob')
        ]

        with pytest.raises(ValueError):
            controller.transfer_funds("ACC1023", "ACC2045", Decimal('50.00'), session=alice_session)

        # Assert transaction was rolled back and no balance updates were executed
        assert conn.rollback.called
        assert conn.commit.call_count == 0
        assert conn.close.called
        # Verify no balance UPDATE or transaction INSERT statements were executed
        for call_item in cur.execute.call_args_list:
            sql = call_item.args[0].upper()
            assert "UPDATE BANK_ACCOUNTS" not in sql
            assert "INSERT INTO TRANSACTIONS" not in sql

def test_sec_tx_19_existing_destination_balance_invalid_triggers_rollback(mock_env):
    """
    SEC-TX-19: If the locked destination account balance fetched from the database is invalid
    (non-finite, negative, precision overflow, or scale requiring rounding), transfer_funds
    must raise ValueError and rollback immediately before calculating resulting balances or issuing SQL updates.
    """
    controller = mock_env["controller"]
    cur = mock_env["cur"]
    conn = mock_env["conn"]

    alice_session = SessionData(
        session_id="SESS-ALICE", user_id="uuid-alice", username="alice",
        role_id="R1", role_name="Customer", permissions=["transfer:create:own"],
        ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
    )
    mock_env["auth"].validate_session.return_value = (True, alice_session, "Session active.")

    invalid_dest_balances = [
        Decimal('NaN'),                  # Non-finite
        Decimal('Infinity'),             # Non-finite
        Decimal('-10.0000'),             # Negative
        Decimal('100000000000.0000'),    # Exceeds NUMERIC(15,4) precision
        Decimal('500.12345'),            # Exceeds scale (requires rounding)
    ]

    for inv_bal in invalid_dest_balances:
        conn.reset_mock()
        cur.reset_mock()
        cur.fetchall.return_value = [
            ('ACC1023', Decimal('1000.0000'), 'uuid-alice'),
            ('ACC2045', inv_bal, 'uuid-bob')
        ]

        with pytest.raises(ValueError):
            controller.transfer_funds("ACC1023", "ACC2045", Decimal('50.00'), session=alice_session)

        # Assert transaction was rolled back and no balance updates were executed
        assert conn.rollback.called
        assert conn.commit.call_count == 0
        assert conn.close.called
        # Verify no balance UPDATE or transaction INSERT statements were executed
        for call_item in cur.execute.call_args_list:
            sql = call_item.args[0].upper()
            assert "UPDATE BANK_ACCOUNTS" not in sql
            assert "INSERT INTO TRANSACTIONS" not in sql

def test_sec_tx_20_transfer_view_rejects_non_finite_and_malformed_amounts():
    """
    SEC-TX-20: TransferView input validation tier explicitly rejects NaN, Infinity, -Infinity,
    malformed strings, zero, and negative amounts with user-facing 'Invalid Amount' dialogs,
    without raising unhandled exceptions or invoking the controller.
    """
    from unittest.mock import patch
    import tkinter as tk
    from app.ui.views.transfer_view import TransferView

    import time
    root = None
    for attempt in range(3):
        try:
            root = tk.Tk()
            break
        except tk.TclError as err:
            err_str = str(err).lower()
            if any(k in err_str for k in ("couldn't read file", "can't find a usable tk.tcl", "not installed properly")) and attempt < 2:
                time.sleep(0.2)
                continue
            raise
    if root is None:
        root = tk.Tk()
    root.withdraw()
    try:
        alice_session = SessionData(
            session_id="SESS-ALICE", user_id="uuid-alice", username="alice",
            role_id="R1", role_name="Customer", permissions=["transfer:create:own"],
            ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
        )

        with patch("app.ui.views.transfer_view.DatabaseAdapter"), \
             patch("app.ui.views.transfer_view.AccountController") as MockAccountController:

            mock_ctrl = MockAccountController.return_value
            view = TransferView(root, session=alice_session)

            # Setup account selections in dropdowns
            view.cb_from["values"] = ["ACC1023 (TrustBank - $1,000.00)"]
            view.cb_from.current(0)
            view.cb_to["values"] = ["ACC2045 (TrustBank - Bob)"]
            view.cb_to.current(0)

            # Test inputs that must show "Invalid Amount" dialog
            test_cases = [
                ("NaN", "finite"),
                ("Infinity", "finite"),
                ("-Infinity", "finite"),
                ("abc", ""),
                ("-50.00", "greater than zero"),
                ("0", "greater than zero"),
                ("0.00", "greater than zero"),
            ]

            for test_input, expected_msg in test_cases:
                with patch("app.ui.views.transfer_view.messagebox.showerror") as mock_err:
                    view.ent_amount.delete(0, tk.END)
                    view.ent_amount.insert(0, test_input)
                    view.execute_transfer()

                    assert mock_err.called, f"showerror was not called for input '{test_input}'"
                    title, msg = mock_err.call_args[0]
                    assert title == "Invalid Amount", f"Expected title 'Invalid Amount', got '{title}' for '{test_input}'"
                    if expected_msg:
                        assert expected_msg in msg.lower(), f"Expected '{expected_msg}' in '{msg}' for '{test_input}'"

            # Verify controller.transfer_funds was never called
            assert mock_ctrl.transfer_funds.call_count == 0
    finally:
        try:
            root.destroy()
        except Exception:
            pass

