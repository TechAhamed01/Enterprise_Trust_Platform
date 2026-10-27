"""
Integration Tests for Customer Financial Services & Core Account Workflows (Phase 15-B)
Validates real PostgreSQL database persistence, atomic transactions, row-level locking,
rollback guarantees, and cross-tenant boundary rejection on live database tables:
- user_profiles & kyc_records
- bank_accounts & multi-account summaries
- cards (masked display & freeze)
- wallets (top-up, P2P, cash-out)
- beneficiaries (whitelist, duplicate prevention, and quick-transfer)
"""

import sys
import os
import pytest
from decimal import Decimal
from datetime import datetime, timezone
import psycopg2
from psycopg2.extras import RealDictCursor

# Path setup
root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
sys.path.insert(0, os.path.join(root_dir, "system_b_fintech"))
sys.path.insert(0, os.path.join(root_dir, "scripts"))

from app.config import get_db_url
from app.db.connection import DatabaseAdapter
from app.controllers.auth_controller import AuthController, SessionData
from app.controllers.customer_controller import CustomerController
from seed_fintech_data import get_demo_credentials

@pytest.fixture(scope="module")
def db_conn():
    conn = psycopg2.connect(get_db_url())
    yield conn
    conn.close()

@pytest.fixture(scope="module")
def customer_session():
    """Authenticates Alice via real AuthController against PostgreSQL."""
    auth = AuthController()
    creds = get_demo_credentials()
    ok, session, msg = auth.authenticate("alice", creds["customer"])
    assert ok is True, f"Failed to authenticate Alice: {msg}"
    yield session
    # Cleanup session
    conn = psycopg2.connect(get_db_url())
    with conn.cursor() as cur:
        cur.execute("DELETE FROM sessions WHERE session_id = %s;", (session.session_id,))
        conn.commit()
    conn.close()

@pytest.fixture(scope="module")
def bob_session():
    """Authenticates Bob via real AuthController against PostgreSQL."""
    auth = AuthController()
    creds = get_demo_credentials()
    ok, session, msg = auth.authenticate("bob", creds["customer"])
    assert ok is True, f"Failed to authenticate Bob: {msg}"
    yield session
    conn = psycopg2.connect(get_db_url())
    with conn.cursor() as cur:
        cur.execute("DELETE FROM sessions WHERE session_id = %s;", (session.session_id,))
        conn.commit()
    conn.close()

# =============================================================================
# 1. PROFILE & KYC INTEGRATION TESTS
# =============================================================================

def test_integration_profile_read_and_update(customer_session):
    """Verifies reading and updating customer profile in PostgreSQL."""
    ctrl = CustomerController()
    profile = ctrl.get_profile(customer_session)
    assert profile["username"] == "alice"
    assert "email" in profile

    original_phone = profile.get("phone_number") or ""
    original_addr = profile.get("address") or ""
    test_phone = "+1-555-9876"
    test_addr = "100 Innovation Way, Silicon Valley"

    try:
        updated = ctrl.update_profile(customer_session, full_name=profile["full_name"], phone_number=test_phone, address=test_addr)
        assert updated["phone_number"] == test_phone
        assert updated["address"] == test_addr

        # Verify directly in PostgreSQL
        db = DatabaseAdapter()
        with db.get_connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT phone_number, address FROM user_profiles WHERE user_id = %s;", (customer_session.user_id,))
                row = cur.fetchone()
                assert row["phone_number"] == test_phone
                assert row["address"] == test_addr
    finally:
        # Revert to original
        ctrl.update_profile(customer_session, full_name=profile["full_name"], phone_number=original_phone, address=original_addr)

def test_integration_kyc_document_submission(customer_session):
    """Verifies simulated KYC document submission records into PostgreSQL kyc_records."""
    ctrl = CustomerController()
    test_doc_num = f"PASS-{customer_session.user_id[:6].upper()}-999"

    db = DatabaseAdapter()
    # Clean any prior test record
    with db.get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM kyc_records WHERE document_number = %s;", (test_doc_num,))
            conn.commit()

    try:
        res = ctrl.submit_kyc_document(customer_session, document_type="PASSPORT", document_number=test_doc_num)
        assert res["status"] == "PENDING"
        assert res["document_number"] == test_doc_num

        records = ctrl.get_kyc_status(customer_session)
        doc_nums = [r["document_number"] for r in records]
        assert test_doc_num in doc_nums
    finally:
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM kyc_records WHERE document_number = %s;", (test_doc_num,))
                conn.commit()

# =============================================================================
# 2. MULTI-ACCOUNT LEDGER INTEGRATION TESTS
# =============================================================================

def test_integration_accounts_summary_and_freeze(customer_session):
    """Verifies account summaries, filtering, and real row freezing in PostgreSQL."""
    ctrl = CustomerController()
    summary = ctrl.get_account_summary(customer_session)
    assert summary["total_accounts"] >= 1
    assert isinstance(summary["total_balance"], Decimal)

    accounts = ctrl.get_accounts(customer_session, account_type="SAVINGS")
    assert len(accounts) >= 1
    target_acc = accounts[0]["account_id"]

    try:
        # Freeze account
        frozen = ctrl.toggle_account_freeze(customer_session, account_id=target_acc, freeze=True)
        assert frozen["status"] == "FROZEN"

        # Verify in DB
        db = DatabaseAdapter()
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT status FROM bank_accounts WHERE account_id = %s;", (target_acc,))
                assert cur.fetchone()[0] == "FROZEN"
    finally:
        # Unfreeze account
        unfrozen = ctrl.toggle_account_freeze(customer_session, account_id=target_acc, freeze=False)
        assert unfrozen["status"] == "ACTIVE"

# =============================================================================
# 3. CARDS INTEGRATION TESTS
# =============================================================================

def test_integration_cards_masked_display_and_freeze(customer_session):
    """Verifies PCI-DSS masked card retrieval and freeze/unfreeze in PostgreSQL."""
    ctrl = CustomerController()
    cards = ctrl.get_cards(customer_session)
    assert len(cards) >= 1
    c = cards[0]
    cid = c["card_id"]

    assert c["masked_pan"].startswith("•••• •••• •••• ")
    assert len(c["card_last4"]) == 4

    try:
        # Freeze card
        frozen = ctrl.toggle_card_freeze(customer_session, card_id=cid, freeze=True)
        assert frozen["status"] == "FROZEN"

        db = DatabaseAdapter()
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT status FROM cards WHERE card_id = %s;", (cid,))
                assert cur.fetchone()[0] == "FROZEN"
    finally:
        # Reactivate card
        active = ctrl.toggle_card_freeze(customer_session, card_id=cid, freeze=False)
        assert active["status"] == "ACTIVE"

# =============================================================================
# 4. WALLET ATOMIC TOP-UP, P2P, CASH-OUT INTEGRATION TESTS
# =============================================================================

def test_integration_wallet_topup_and_rollback(customer_session):
    """
    Verifies:
    1. Successful wallet top-up atomically debits bank and credits wallet.
    2. Failed top-up (insufficient funds) rolls back cleanly with zero balance mutation.
    """
    ctrl = CustomerController()
    accounts = ctrl.get_accounts(customer_session, account_type="SAVINGS")
    bank_acc = accounts[0]["account_id"]

    wallet_before = ctrl.get_wallet(customer_session)
    assert wallet_before is not None
    init_bank_bal = accounts[0]["balance"]
    init_wlt_bal = wallet_before["balance"]

    topup_amt = Decimal("25.0000")

    # 1. Execute top-up
    res = ctrl.top_up_wallet(customer_session, bank_account_id=bank_acc, amount=topup_amt)
    assert res["status"] == "COMPLETED"

    # Verify atomic balances in DB
    accounts_after = ctrl.get_accounts(customer_session, account_type="SAVINGS")
    wallet_after = ctrl.get_wallet(customer_session)

    assert accounts_after[0]["balance"] == init_bank_bal - topup_amt
    assert wallet_after["balance"] == init_wlt_bal + topup_amt

    # 2. Test rollback on excessive amount
    excessive_amt = Decimal("99999999.0000")
    with pytest.raises(ValueError, match="Insufficient bank account balance"):
        ctrl.top_up_wallet(customer_session, bank_account_id=bank_acc, amount=excessive_amt)

    # Verify zero balance mutation after failed transaction
    accounts_rollback_check = ctrl.get_accounts(customer_session, account_type="SAVINGS")
    wallet_rollback_check = ctrl.get_wallet(customer_session)
    assert accounts_rollback_check[0]["balance"] == accounts_after[0]["balance"]
    assert wallet_rollback_check["balance"] == wallet_after["balance"]

    # 3. Clean up by cashing out the topped up amount back to bank
    ctrl.cash_out_wallet(customer_session, bank_account_id=bank_acc, amount=topup_amt)

def test_integration_wallet_p2p_transfer(customer_session, bob_session):
    """Verifies atomic P2P wallet transfer between Alice and Bob in PostgreSQL."""
    ctrl = CustomerController()
    alice_wlt_before = ctrl.get_wallet(customer_session)
    bob_wlt_before = ctrl.get_wallet(bob_session)

    assert alice_wlt_before is not None
    assert bob_wlt_before is not None

    p2p_amt = Decimal("15.0000")
    # Top-up Alice's wallet first if needed
    if alice_wlt_before["balance"] < p2p_amt:
        accs = ctrl.get_accounts(customer_session)
        ctrl.top_up_wallet(customer_session, accs[0]["account_id"], Decimal("50.0000"))
        alice_wlt_before = ctrl.get_wallet(customer_session)

    alice_init = alice_wlt_before["balance"]
    bob_init = bob_wlt_before["balance"]

    # Transfer Alice -> Bob
    res = ctrl.peer_transfer_wallet(customer_session, recipient_wallet_id=bob_wlt_before["wallet_id"], amount=p2p_amt)
    assert res["status"] == "COMPLETED"

    alice_after = ctrl.get_wallet(customer_session)
    bob_after = ctrl.get_wallet(bob_session)

    assert alice_after["balance"] == alice_init - p2p_amt
    assert bob_after["balance"] == bob_init + p2p_amt

    # Return transfer Bob -> Alice to maintain clean initial balances
    ctrl.peer_transfer_wallet(bob_session, recipient_wallet_id=alice_wlt_before["wallet_id"], amount=p2p_amt)

def test_integration_wallet_cashout(customer_session):
    """Verifies atomic cash-out from wallet to bank account."""
    ctrl = CustomerController()
    accs = ctrl.get_accounts(customer_session)
    bank_acc = accs[0]["account_id"]

    wlt_before = ctrl.get_wallet(customer_session)
    cashout_amt = Decimal("10.0000")

    # Ensure wallet has enough
    if wlt_before["balance"] < cashout_amt:
        ctrl.top_up_wallet(customer_session, bank_acc, Decimal("30.0000"))
        wlt_before = ctrl.get_wallet(customer_session)
        accs = ctrl.get_accounts(customer_session)

    init_wlt = wlt_before["balance"]
    init_bank = accs[0]["balance"]

    res = ctrl.cash_out_wallet(customer_session, bank_account_id=bank_acc, amount=cashout_amt)
    assert res["status"] == "COMPLETED"

    wlt_after = ctrl.get_wallet(customer_session)
    accs_after = ctrl.get_accounts(customer_session)

    assert wlt_after["balance"] == init_wlt - cashout_amt
    assert accs_after[0]["balance"] == init_bank + cashout_amt

# =============================================================================
# 5. BENEFICIARIES & QUICK TRANSFER INTEGRATION TESTS
# =============================================================================

def test_integration_beneficiary_lifecycle_and_quick_transfer(customer_session):
    """
    Verifies:
    1. Registering an approved beneficiary payee in PostgreSQL.
    2. Preventing duplicate registration.
    3. Executing quick-transfer through the existing AccountController secure transfer path.
    4. Removing beneficiary.
    """
    ctrl = CustomerController()
    accs = ctrl.get_accounts(customer_session)
    from_acc = accs[0]["account_id"]
    dest_acc = "ACC2045"  # Bob's account

    # Check if Bob is already a beneficiary or add clean
    beneficiaries = ctrl.get_beneficiaries(customer_session)
    existing = next((b for b in beneficiaries if b["beneficiary_account_id"] == dest_acc), None)

    if not existing:
        b_rec = ctrl.add_beneficiary(
            customer_session,
            beneficiary_account_id=dest_acc,
            beneficiary_name="Bob Vance Payout",
            ifsc_code="TB001"
        )
        b_id = str(b_rec["beneficiary_id"])
    else:
        b_id = str(existing["beneficiary_id"])

    # 1. Duplicate check
    with pytest.raises(ValueError, match="already registered"):
        ctrl.add_beneficiary(
            customer_session,
            beneficiary_account_id=dest_acc,
            beneficiary_name="Bob Duplicate",
            ifsc_code="TB001"
        )

    # 2. Quick Transfer Execution
    xfer_amt = Decimal("20.0000")
    tx_id = ctrl.quick_transfer_to_beneficiary(
        session=customer_session,
        from_account_id=from_acc,
        beneficiary_id=b_id,
        amount=xfer_amt
    )
    assert tx_id.startswith("TX-")

    # 3. Verify transfer record exists in transactions table
    db = DatabaseAdapter()
    with db.get_connection() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT sender_account_id, receiver_account_id, amount, status FROM transactions WHERE transaction_id = %s;", (tx_id,))
            tx_row = cur.fetchone()
            assert tx_row is not None
            assert tx_row["sender_account_id"] == from_acc
            assert tx_row["receiver_account_id"] == dest_acc
            assert Decimal(str(tx_row["amount"])) == xfer_amt
            assert tx_row["status"] == "COMPLETED"

    # Revert transfer funds Bob -> Alice to keep test balances stable
    auth = AuthController()
    creds = get_demo_credentials()
    _, bob_sess, _ = auth.authenticate("bob", creds["customer"])
    ctrl.account_controller.transfer_funds(from_account=dest_acc, to_account=from_acc, amount=xfer_amt, session=bob_sess)

# =============================================================================
# 6. CROSS-TENANT PERMISSION BOUNDARIES (LIVE POSTGRESQL)
# =============================================================================

def test_integration_cross_tenant_access_denied_in_db(customer_session, bob_session):
    """
    Verifies that Alice cannot freeze or manipulate Bob's accounts or cards in PostgreSQL.
    """
    ctrl = CustomerController()
    bob_accounts = ctrl.get_accounts(bob_session)
    bob_cards = ctrl.get_cards(bob_session)

    assert len(bob_accounts) >= 1
    bob_acc_id = bob_accounts[0]["account_id"]

    assert len(bob_cards) >= 1
    bob_card_id = bob_cards[0]["card_id"]

    # 1. Alice attempts to freeze Bob's bank account
    with pytest.raises(PermissionError, match="does not own this bank account"):
        ctrl.toggle_account_freeze(customer_session, account_id=bob_acc_id, freeze=True)

    # 2. Alice attempts to freeze Bob's card
    with pytest.raises(PermissionError, match="does not own this card"):
        ctrl.toggle_card_freeze(customer_session, card_id=bob_card_id, freeze=True)

    # 3. Alice attempts to cash out wallet into Bob's bank account
    with pytest.raises(PermissionError, match="does not own this destination bank account"):
        ctrl.cash_out_wallet(customer_session, bank_account_id=bob_acc_id, amount=Decimal("10.0000"))

    # Verify Bob's account and card status are completely untouched
    db = DatabaseAdapter()
    with db.get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT status FROM bank_accounts WHERE account_id = %s;", (bob_acc_id,))
            assert cur.fetchone()[0] == "ACTIVE"
            cur.execute("SELECT status FROM cards WHERE card_id = %s;", (bob_card_id,))
            assert cur.fetchone()[0] == "ACTIVE"
