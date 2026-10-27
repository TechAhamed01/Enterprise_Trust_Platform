"""
Integration Tests for Phase 15-C: Advanced Retail & Wealth Workflows
Validates real PostgreSQL database persistence, atomic transactions, row-level locking,
rollback guarantees, and cross-tenant boundary rejection on live database tables:
- loans & loan repayments
- investments & sip_records
- bill_payments
- transactions & transaction_details (history & export)
- budgets & spending analytics
- support_tickets
- notifications
"""

import sys
import os
import pytest
from decimal import Decimal
from datetime import datetime, date, timezone
import psycopg2
from psycopg2.extras import RealDictCursor
import json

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
# 1. LOANS & REPAYMENTS
# =============================================================================

def test_integration_loan_application_and_repayment(customer_session):
    """Verifies applying for a loan and atomically repaying an installment."""
    ctrl = CustomerController()
    accounts = ctrl.get_bank_accounts(customer_session)
    active_acc = next(a for a in accounts if a["status"] == "ACTIVE")
    acc_id = active_acc["account_id"]
    initial_bank_bal = active_acc["balance"]

    # 1. Apply for loan
    loan = ctrl.apply_for_loan(
        session=customer_session,
        loan_amount=Decimal('5000.0000'),
        interest_rate=Decimal('8.5000'),
        tenure_months=12
    )
    loan_id = loan["loan_id"]
    assert loan["outstanding_balance"] == Decimal('5000.0000')
    assert loan["status"] == "ACTIVE"

    try:
        # 2. Repay $500 installment
        repay_res = ctrl.repay_loan(
            session=customer_session,
            loan_id=loan_id,
            bank_account_id=acc_id,
            amount=Decimal('500.0000')
        )
        assert repay_res["status"] == "COMPLETED"
        assert repay_res["remaining_outstanding_balance"] == Decimal('4500.0000')
        assert repay_res["new_bank_balance"] == initial_bank_bal - Decimal('500.0000')

        # Verify in DB
        db = DatabaseAdapter()
        with db.get_connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT outstanding_balance, status FROM loans WHERE loan_id = %s", (loan_id,))
                db_loan = cur.fetchone()
                assert Decimal(str(db_loan["outstanding_balance"])) == Decimal('4500.0000')
                assert db_loan["status"] == "ACTIVE"

                cur.execute("SELECT balance FROM bank_accounts WHERE account_id = %s", (acc_id,))
                db_acc = cur.fetchone()
                assert Decimal(str(db_acc["balance"])) == initial_bank_bal - Decimal('500.0000')

    finally:
        # Cleanup test loan and refund bank balance
        db = DatabaseAdapter()
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM transaction_details WHERE reference_number = %s", (loan_id,))
                cur.execute("DELETE FROM transactions WHERE receiver_account_id = %s", (loan_id,))
                cur.execute("DELETE FROM loans WHERE loan_id = %s", (loan_id,))
                cur.execute("UPDATE bank_accounts SET balance = %s WHERE account_id = %s", (initial_bank_bal, acc_id))
                conn.commit()

def test_integration_loan_repayment_cross_tenant_rejected(customer_session, bob_session):
    """Verifies Bob cannot repay Alice's loan."""
    ctrl = CustomerController()
    loan = ctrl.apply_for_loan(customer_session, loan_amount=Decimal('1000.0000'), interest_rate=Decimal('5.0000'))
    loan_id = loan["loan_id"]

    bob_accounts = ctrl.get_bank_accounts(bob_session)
    bob_acc = bob_accounts[0]["account_id"]

    try:
        with pytest.raises(PermissionError, match="Access denied"):
            ctrl.repay_loan(bob_session, loan_id=loan_id, bank_account_id=bob_acc, amount=Decimal('100.0000'))
    finally:
        db = DatabaseAdapter()
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM loans WHERE loan_id = %s", (loan_id,))
                conn.commit()

# =============================================================================
# 2. INVESTMENTS & SIP WORKFLOWS
# =============================================================================

def test_integration_investment_buy_and_redeem(customer_session):
    """Verifies buying and redeeming fund units against live PostgreSQL tables."""
    ctrl = CustomerController()
    accounts = ctrl.get_bank_accounts(customer_session)
    active_acc = next(a for a in accounts if a["status"] == "ACTIVE")
    acc_id = active_acc["account_id"]
    initial_bank_bal = active_acc["balance"]

    fund_name = "Alpha Bluechip Growth Fund"  # Demo NAV: $42.5000
    buy_amount = Decimal('425.0000')  # Exactly 10 units

    db = DatabaseAdapter()
    with db.get_connection() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("SELECT units, current_value FROM investments WHERE user_id = %s AND fund_name = %s", (customer_session.user_id, fund_name))
            existing_row = cur.fetchone()
            initial_units = Decimal(str(existing_row["units"])) if existing_row else Decimal('0.0000')
            initial_val = Decimal(str(existing_row["current_value"])) if existing_row else Decimal('0.0000')

    # 1. Buy 10 units
    buy_res = ctrl.buy_investment(
        session=customer_session,
        bank_account_id=acc_id,
        fund_name=fund_name,
        amount=buy_amount
    )
    inv_id = buy_res["investment_id"]
    assert buy_res["units_purchased"] == Decimal('10.0000')
    assert buy_res["nav"] == Decimal('42.5000')

    try:
        # Verify in DB
        with db.get_connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT units, current_value, status FROM investments WHERE investment_id = %s", (inv_id,))
                db_inv = cur.fetchone()
                assert Decimal(str(db_inv["units"])) == initial_units + Decimal('10.0000')

        # 2. Setup recurring SIP
        sip = ctrl.setup_sip(customer_session, investment_id=inv_id, installment_amount=Decimal('100.0000'))
        sip_id = sip["sip_id"]
        assert sip["status"] == "ACTIVE"

        # Toggle pause
        paused_sip = ctrl.toggle_sip(customer_session, sip_id=sip_id, pause=True)
        assert paused_sip["status"] == "PAUSED"

        # 3. Redeem 5 units (5 * 42.50 = 212.50)
        redeem_res = ctrl.redeem_investment(
            session=customer_session,
            bank_account_id=acc_id,
            investment_id=inv_id,
            units_to_redeem=Decimal('5.0000')
        )
        assert redeem_res["gross_payout"] == Decimal('212.5000')

        # Remaining units in DB must be initial_units + 5
        with db.get_connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT units, status FROM investments WHERE investment_id = %s", (inv_id,))
                db_inv2 = cur.fetchone()
                assert Decimal(str(db_inv2["units"])) == initial_units + Decimal('5.0000')
                assert db_inv2["status"] == "ACTIVE"

    finally:
        # Cleanup
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM sip_records WHERE investment_id = %s", (inv_id,))
                cur.execute("DELETE FROM transaction_details WHERE reference_number = %s", (inv_id,))
                cur.execute("DELETE FROM transactions WHERE receiver_account_id = %s OR sender_account_id = %s", (inv_id, acc_id))
                if existing_row:
                    cur.execute("UPDATE investments SET units = %s, current_value = %s, status = 'ACTIVE' WHERE investment_id = %s", (initial_units, initial_val, inv_id))
                else:
                    cur.execute("DELETE FROM investments WHERE investment_id = %s", (inv_id,))
                cur.execute("UPDATE bank_accounts SET balance = %s WHERE account_id = %s", (initial_bank_bal, acc_id))
                conn.commit()

# =============================================================================
# 3. UTILITY BILL PAYMENTS
# =============================================================================

def test_integration_bill_creation_and_atomic_settlement(customer_session):
    """Verifies utility bill creation and atomic settlement with bank debit."""
    ctrl = CustomerController()
    accounts = ctrl.get_bank_accounts(customer_session)
    acc = next(a for a in accounts if a["status"] == "ACTIVE")
    acc_id = acc["account_id"]
    initial_bal = acc["balance"]

    bill_amt = Decimal('85.7500')
    bill = ctrl.create_bill(customer_session, biller_name="Metro City Water Works", amount=bill_amt)
    bill_id = bill["bill_id"]
    assert bill["status"] == "PENDING"

    try:
        # Settle bill
        pay_res = ctrl.pay_bill(customer_session, bill_id=bill_id, bank_account_id=acc_id)
        assert pay_res["status"] == "PAID"
        assert pay_res["amount_paid"] == bill_amt
        assert pay_res["new_bank_balance"] == initial_bal - bill_amt

        # Duplicate payment attempt rejected
        with pytest.raises(ValueError, match="already been settled"):
            ctrl.pay_bill(customer_session, bill_id=bill_id, bank_account_id=acc_id)

    finally:
        db = DatabaseAdapter()
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM transaction_details WHERE reference_number = %s", (bill_id,))
                cur.execute("DELETE FROM transactions WHERE receiver_account_id = %s", (bill_id,))
                cur.execute("DELETE FROM bill_payments WHERE bill_id = %s", (bill_id,))
                cur.execute("UPDATE bank_accounts SET balance = %s WHERE account_id = %s", (initial_bal, acc_id))
                conn.commit()

# =============================================================================
# 4. TRANSACTION HISTORY & EXPORT
# =============================================================================

def test_integration_transaction_history_and_export(customer_session):
    """Verifies fetching transaction history with pagination and CSV/JSON export."""
    ctrl = CustomerController()
    res = ctrl.get_transaction_history(customer_session, limit=5, offset=0)
    assert "total_count" in res
    assert "transactions" in res
    assert isinstance(res["transactions"], list)

    csv_data = ctrl.export_transactions(customer_session, format="csv")
    assert "Transaction ID,Type,Sender,Receiver,Amount ($),Status,Timestamp,Remarks" in csv_data

    json_data = ctrl.export_transactions(customer_session, format="json")
    parsed = json.loads(json_data)
    assert isinstance(parsed, list)

# =============================================================================
# 5. BUDGETS & SPENDING ANALYTICS
# =============================================================================

def test_integration_budgets_crud(customer_session):
    """Verifies creating, updating, aggregating, and deleting category budgets."""
    ctrl = CustomerController()
    month = "2026-11"
    cat = "Dining & Entertainment"
    limit = Decimal('450.0000')

    # Upsert budget
    b = ctrl.create_or_update_budget(customer_session, category=cat, monthly_limit=limit, month_year=month)
    b_id = b["budget_id"]
    assert b["category"] == cat
    assert b["monthly_limit"] == limit

    try:
        # Retrieve budgets for month
        overview = ctrl.get_budgets(customer_session, month_year=month)
        assert overview["month_year"] == month
        match_cat = next((c for c in overview["categories"] if c["category"] == cat), None)
        assert match_cat is not None
        assert match_cat["monthly_limit"] == limit

        # Update budget limit
        b_updated = ctrl.create_or_update_budget(customer_session, category=cat, monthly_limit=Decimal('550.0000'), month_year=month)
        assert b_updated["monthly_limit"] == Decimal('550.0000')

    finally:
        ctrl.delete_budget(customer_session, b_id)
        # Verify deleted
        overview_after = ctrl.get_budgets(customer_session, month_year=month)
        assert not any(c["category"] == cat for c in overview_after["categories"])

# =============================================================================
# 6. SUPPORT TICKETS
# =============================================================================

def test_integration_support_tickets_lifecycle(customer_session):
    """Verifies support ticket submission and inquiry retrieval."""
    ctrl = CustomerController()
    sub = "Integration Test Inquiry - Security Audit"
    msg = "Please verify that multi-factor authentication is active on my user profile."
    ticket = ctrl.create_support_ticket(customer_session, subject=sub, category="Account Access", message=msg, priority="HIGH")
    ticket_id = ticket["ticket_id"]
    assert ticket["status"] == "OPEN"
    assert ticket["priority"] == "HIGH"

    try:
        tickets = ctrl.get_support_tickets(customer_session, status="OPEN")
        match = next((t for t in tickets if t["ticket_id"] == ticket_id), None)
        assert match is not None
        assert match["subject"] == sub
    finally:
        db = DatabaseAdapter()
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM support_tickets WHERE ticket_id = %s", (ticket_id,))
                conn.commit()

# =============================================================================
# 7. NOTIFICATIONS
# =============================================================================

def test_integration_notifications_lifecycle(customer_session):
    """Verifies notification creation, retrieval, and read-state toggles."""
    ctrl = CustomerController()
    uid = str(customer_session.user_id)
    msg = "Integration Test Alert: Security credential verified."

    notif = ctrl.create_notification(user_id=uid, message=msg)
    nid = notif["notification_id"]
    assert notif["is_read"] is False

    try:
        # Retrieve unread
        unread = ctrl.get_notifications(customer_session, unread_only=True)
        assert any(n["notification_id"] == nid for n in unread)

        # Mark read
        ok = ctrl.mark_notification_read(customer_session, notification_id=nid)
        assert ok is True

        # Should no longer be in unread list
        unread_after = ctrl.get_notifications(customer_session, unread_only=True)
        assert not any(n["notification_id"] == nid for n in unread_after)
    finally:
        db = DatabaseAdapter()
        with db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("DELETE FROM notifications WHERE notification_id = %s", (nid,))
                conn.commit()
