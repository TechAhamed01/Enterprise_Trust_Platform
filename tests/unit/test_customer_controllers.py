"""
Unit Tests for Customer Financial Services & Core Account Workflows (Phase 15-B)
Verifies:
- Default-deny session validation across all 5 modules.
- Strict ownership boundary enforcement (cross-tenant access rejected).
- Decimal NUMERIC(15,4) scale/precision validation.
- Masked card PAN PCI-DSS compliance (zero PAN, CVV, or PIN exposure).
- Deadlock-free sorted wallet locking for P2P transfers.
- IFSC code format validation and duplicate prevention.
- Quick-transfer invariant delegation through AccountController.
Uses mocked adapters with zero live database connections.
"""

import sys
import os
import pytest
from decimal import Decimal
from datetime import datetime, timezone
from unittest.mock import MagicMock, call

# Add system_b_fintech to path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../system_b_fintech")))

from app.controllers.customer_controller import CustomerController, validate_ifsc_code
from app.controllers.auth_controller import SessionData

@pytest.fixture
def mock_env():
    """Provides isolated mock adapters for CustomerController unit testing."""
    mock_db = MagicMock()
    mock_conn = MagicMock()
    mock_cur = MagicMock()

    mock_db.get_connection.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

    mock_audit = MagicMock()
    mock_auth = MagicMock()
    mock_acc_ctrl = MagicMock()

    controller = CustomerController(
        db_adapter=mock_db,
        audit_logger=mock_audit,
        auth_controller=mock_auth,
        account_controller=mock_acc_ctrl
    )

    valid_session = SessionData(
        session_id="SESS-CUST-ALICE-01",
        user_id="user-alice-uuid-001",
        username="alice",
        role_id="ROLE_CUSTOMER",
        role_name="Customer",
        permissions=["account:read", "account:write"],
        ip_address="192.168.1.10",
        login_time=datetime.now(timezone.utc)
    )

    mock_auth.validate_session.return_value = (True, valid_session, "Session active")

    return {
        "controller": controller,
        "db": mock_db,
        "conn": mock_conn,
        "cur": mock_cur,
        "audit": mock_audit,
        "auth": mock_auth,
        "acc_ctrl": mock_acc_ctrl,
        "session": valid_session
    }

# =============================================================================
# 1. AUTHENTICATION & DEFAULT-DENY SESSION GUARDS
# =============================================================================

def test_unauthenticated_requests_rejected(mock_env):
    """Verifies that calling any controller method without a valid session raises PermissionError."""
    ctrl = mock_env["controller"]

    with pytest.raises(PermissionError, match="Unauthenticated request"):
        ctrl.get_profile(None)

    with pytest.raises(PermissionError, match="Unauthenticated request"):
        ctrl.get_accounts(None)

    with pytest.raises(PermissionError, match="Unauthenticated request"):
        ctrl.get_cards(None)

    with pytest.raises(PermissionError, match="Unauthenticated request"):
        ctrl.get_wallet(None)

    with pytest.raises(PermissionError, match="Unauthenticated request"):
        ctrl.get_beneficiaries(None)

def test_expired_or_invalid_session_rejected(mock_env):
    """Verifies that an expired or revoked session is rejected across endpoints."""
    ctrl = mock_env["controller"]
    mock_env["auth"].validate_session.return_value = (False, None, "Session expired at timeout")

    with pytest.raises(PermissionError, match="Session invalid or expired"):
        ctrl.get_profile(mock_env["session"])

    with pytest.raises(PermissionError, match="Session invalid or expired"):
        ctrl.toggle_account_freeze(mock_env["session"], "ACC1023", freeze=True)

# =============================================================================
# 2. PROFILE & KYC UNIT TESTS
# =============================================================================

def test_profile_cross_user_access_rejected(mock_env):
    """Verifies caller cannot view another customer's profile."""
    ctrl = mock_env["controller"]
    other_user_id = "user-bob-uuid-002"

    with pytest.raises(PermissionError, match="does not own this profile"):
        ctrl.get_profile(mock_env["session"], user_id=other_user_id)

def test_profile_update_validation(mock_env):
    """Verifies full_name validation and length constraints."""
    ctrl = mock_env["controller"]

    with pytest.raises(ValueError, match="Full name cannot be empty"):
        ctrl.update_profile(mock_env["session"], full_name="   ", phone_number="+123", address="Street")

    with pytest.raises(ValueError, match="Full name exceeds maximum length"):
        ctrl.update_profile(mock_env["session"], full_name="A" * 129, phone_number="+123", address="Street")

def test_kyc_document_type_validation(mock_env):
    """Verifies invalid document types are rejected."""
    ctrl = mock_env["controller"]

    with pytest.raises(ValueError, match="Invalid document type"):
        ctrl.submit_kyc_document(mock_env["session"], document_type="STUDENT_ID", document_number="ST123")

    with pytest.raises(ValueError, match="Document number cannot be empty"):
        ctrl.submit_kyc_document(mock_env["session"], document_type="PASSPORT", document_number="   ")

# =============================================================================
# 3. MULTI-ACCOUNT LEDGER UNIT TESTS
# =============================================================================

def test_account_freeze_ownership_enforcement(mock_env):
    """Verifies a customer cannot freeze an account owned by another user."""
    ctrl = mock_env["controller"]
    cur = mock_env["cur"]

    # Mock DB returning an account owned by Bob
    cur.fetchone.return_value = {
        "account_id": "ACC2045",
        "user_id": "user-bob-uuid-002",
        "status": "ACTIVE"
    }

    with pytest.raises(PermissionError, match="does not own this bank account"):
        ctrl.toggle_account_freeze(mock_env["session"], account_id="ACC2045", freeze=True)

def test_account_summary_decimal_precision(mock_env):
    """Verifies aggregate account balance calculation preserves exact Decimal precision."""
    ctrl = mock_env["controller"]
    cur = mock_env["cur"]

    cur.fetchall.return_value = [
        {"account_id": "ACC1", "user_id": mock_env["session"].user_id, "account_type": "SAVINGS", "bank_name": "TB", "ifsc_code": "TB001", "balance": "1000.5000", "status": "ACTIVE"},
        {"account_id": "ACC2", "user_id": mock_env["session"].user_id, "account_type": "CURRENT", "bank_name": "TB", "ifsc_code": "TB001", "balance": "2500.2500", "status": "ACTIVE"},
        {"account_id": "ACC3", "user_id": mock_env["session"].user_id, "account_type": "SAVINGS", "bank_name": "TB", "ifsc_code": "TB001", "balance": "500.0000", "status": "FROZEN"}
    ]

    summary = ctrl.get_account_summary(mock_env["session"])
    assert isinstance(summary["total_balance"], Decimal)
    assert summary["total_balance"] == Decimal("4000.7500")
    assert summary["total_accounts"] == 3
    assert summary["active_accounts"] == 2
    assert summary["frozen_accounts"] == 1

# =============================================================================
# 4. CARDS & PCI-DSS MINIMIZATION UNIT TESTS
# =============================================================================

def test_card_retrieval_pci_dss_masking(mock_env):
    """Verifies that cards are masked and never expose sensitive PANs."""
    ctrl = mock_env["controller"]
    cur = mock_env["cur"]

    cur.fetchall.return_value = [
        {
            "card_id": "CRD-01",
            "user_id": mock_env["session"].user_id,
            "card_type": "DEBIT",
            "expiry_date": "2028-12-31",
            "status": "ACTIVE",
            "issued_at": datetime.now(timezone.utc),
            "card_last4": "4421",
            "card_network": "VISA"
        }
    ]

    cards = ctrl.get_cards(mock_env["session"])
    assert len(cards) == 1
    c = cards[0]
    assert c["masked_pan"] == "•••• •••• •••• 4421"
    assert "card_number_hash" not in c
    assert "cvv" not in c
    assert "pin" not in c
    assert c["daily_atm_limit"] == Decimal("1000.0000")
    assert c["daily_pos_limit"] == Decimal("5000.0000")

def test_card_freeze_ownership(mock_env):
    """Verifies cross-tenant card freeze attempts are denied."""
    ctrl = mock_env["controller"]
    cur = mock_env["cur"]

    cur.fetchone.return_value = {
        "card_id": "CRD-BOB-01",
        "user_id": "user-bob-uuid-002",
        "status": "ACTIVE"
    }

    with pytest.raises(PermissionError, match="does not own this card"):
        ctrl.toggle_card_freeze(mock_env["session"], card_id="CRD-BOB-01", freeze=True)

# =============================================================================
# 5. WALLET TOP-UP, P2P, CASHOUT UNIT TESTS
# =============================================================================

def test_wallet_topup_decimal_validation(mock_env):
    """Verifies invalid top-up amounts (negative, zero, scale > 4) are rejected."""
    ctrl = mock_env["controller"]

    with pytest.raises(ValueError, match="must be positive"):
        ctrl.top_up_wallet(mock_env["session"], "ACC1023", Decimal("0.00"))

    with pytest.raises(ValueError, match="must be positive"):
        ctrl.top_up_wallet(mock_env["session"], "ACC1023", Decimal("-50.00"))

    with pytest.raises(ValueError, match="exceeds maximum supported scale of 4 decimal places"):
        ctrl.top_up_wallet(mock_env["session"], "ACC1023", Decimal("50.12345"))

def test_wallet_topup_insufficient_bank_balance(mock_env):
    """Verifies top-up fails gracefully when bank account has insufficient balance."""
    ctrl = mock_env["controller"]
    cur = mock_env["cur"]

    # Bank account has $10.00
    cur.fetchone.side_effect = [
        {"account_id": "ACC1023", "user_id": mock_env["session"].user_id, "balance": "10.0000", "status": "ACTIVE"},
        {"wallet_id": "WLT-ALICE-01", "user_id": mock_env["session"].user_id, "balance": "5.0000", "status": "ACTIVE"}
    ]

    with pytest.raises(ValueError, match="Insufficient bank account balance"):
        ctrl.top_up_wallet(mock_env["session"], "ACC1023", Decimal("50.00"))

def test_wallet_p2p_deadlock_free_sorting(mock_env):
    """Verifies that P2P wallet transfers query row locks in sorted ID order."""
    ctrl = mock_env["controller"]
    cur = mock_env["cur"]

    cur.fetchone.return_value = {
        "wallet_id": "WLT-ZETA-01",
        "user_id": mock_env["session"].user_id,
        "status": "ACTIVE"
    }

    cur.fetchall.return_value = [
        {"wallet_id": "WLT-ALPHA-01", "user_id": "user-bob-uuid", "balance": "10.0000", "status": "ACTIVE"},
        {"wallet_id": "WLT-ZETA-01", "user_id": mock_env["session"].user_id, "balance": "100.0000", "status": "ACTIVE"}
    ]

    res = ctrl.peer_transfer_wallet(mock_env["session"], recipient_wallet_id="WLT-ALPHA-01", amount=Decimal("25.0000"))
    assert res["status"] == "COMPLETED"

    # Inspect cur.execute call for locking query to verify sorted order
    lock_call = [c for c in cur.execute.call_args_list if "FOR UPDATE" in str(c)]
    assert len(lock_call) >= 1
    args = lock_call[0][0]
    # Parameter should be tuple ('WLT-ALPHA-01', 'WLT-ZETA-01') sorted alphabetically
    assert args[1][0] == ("WLT-ALPHA-01", "WLT-ZETA-01")

def test_wallet_p2p_self_transfer_rejected(mock_env):
    """Verifies that sending wallet P2P transfer to own wallet ID is rejected."""
    ctrl = mock_env["controller"]
    cur = mock_env["cur"]

    cur.fetchone.return_value = {
        "wallet_id": "WLT-ALICE-01",
        "user_id": mock_env["session"].user_id,
        "status": "ACTIVE"
    }

    with pytest.raises(ValueError, match="must be distinct"):
        ctrl.peer_transfer_wallet(mock_env["session"], recipient_wallet_id="WLT-ALICE-01", amount=Decimal("10.00"))

def test_wallet_cashout_ownership(mock_env):
    """Verifies cashing out to a bank account owned by someone else is rejected."""
    ctrl = mock_env["controller"]
    cur = mock_env["cur"]

    cur.fetchone.side_effect = [
        {"wallet_id": "WLT-ALICE-01", "user_id": mock_env["session"].user_id, "balance": "50.0000", "status": "ACTIVE"},
        {"account_id": "ACC2045", "user_id": "user-bob-uuid-002", "balance": "100.0000", "status": "ACTIVE"}
    ]

    with pytest.raises(PermissionError, match="does not own this destination bank account"):
        ctrl.cash_out_wallet(mock_env["session"], bank_account_id="ACC2045", amount=Decimal("20.00"))

# =============================================================================
# 6. BENEFICIARY WHITELIST & IFSC FORMAT VALIDATION
# =============================================================================

def test_ifsc_code_format_validation():
    """Verifies IFSC validator accepts standard and internal bank codes, rejects malformed codes."""
    # Valid standard 11-character RBI format
    assert validate_ifsc_code("SBIN0000123") == "SBIN0000123"
    assert validate_ifsc_code("hdfc0001234") == "HDFC0001234"

    # Valid internal synthetic branch codes
    assert validate_ifsc_code("TB001") == "TB001"
    assert validate_ifsc_code("tb002") == "TB002"

    # Invalid formats
    with pytest.raises(ValueError, match="between 4 and 11 alphanumeric characters"):
        validate_ifsc_code("TOO_LONG_CODE_123")

    with pytest.raises(ValueError, match="Invalid IFSC code format"):
        validate_ifsc_code("BAD@IFSC")

    with pytest.raises(ValueError, match="Invalid IFSC code format"):
        validate_ifsc_code("1234")

    with pytest.raises(ValueError, match="IFSC code cannot be empty"):
        validate_ifsc_code("   ")

def test_beneficiary_duplicate_prevention(mock_env):
    """Verifies duplicate beneficiary registration raises ValueError."""
    ctrl = mock_env["controller"]
    cur = mock_env["cur"]

    # First call checks self-account (returns None), second checks duplicate (returns existing row)
    cur.fetchone.side_effect = [
        None,
        {"beneficiary_id": "b-existing-id", "status": "ACTIVE"}
    ]

    with pytest.raises(ValueError, match="already registered in your address book"):
        ctrl.add_beneficiary(
            mock_env["session"],
            beneficiary_account_id="ACC2045",
            beneficiary_name="Bob Vance",
            ifsc_code="TB001"
        )

def test_beneficiary_quick_transfer_delegation(mock_env):
    """
    CRITICAL ARCHITECTURAL TEST:
    Verifies quick_transfer_to_beneficiary delegates directly to AccountController.transfer_funds
    without bypassing any secure transfer invariants.
    """
    ctrl = mock_env["controller"]
    cur = mock_env["cur"]
    acc_ctrl = mock_env["acc_ctrl"]

    cur.fetchone.return_value = {
        "beneficiary_id": "b-uuid-001",
        "user_id": mock_env["session"].user_id,
        "beneficiary_account_id": "ACC2045",
        "status": "ACTIVE"
    }

    acc_ctrl.transfer_funds.return_value = "TX-SECURE-DELEGATED-001"

    tx_id = ctrl.quick_transfer_to_beneficiary(
        session=mock_env["session"],
        from_account_id="ACC1023",
        beneficiary_id="b-uuid-001",
        amount=Decimal("150.0000")
    )

    assert tx_id == "TX-SECURE-DELEGATED-001"
    acc_ctrl.transfer_funds.assert_called_once_with(
        from_account="ACC1023",
        to_account="ACC2045",
        amount=Decimal("150.0000"),
        session=mock_env["session"]
    )
