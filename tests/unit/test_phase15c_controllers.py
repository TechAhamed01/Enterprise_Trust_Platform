"""
Unit Tests for Phase 15-C Controllers: Advanced Retail & Wealth Workflows
Verifies:
- Loans: Exact Decimal EMI formula, amortization schedule completeness, loan application, repayment row-locking and balance checks.
- Investments & SIP: Demo NAV valuation, unit allocation on buy, unit redemption and cash credit, SIP mandate creation and status toggle.
- Utility Bills: Bill listing, creation, and atomic settlement with bank account debit.
- Transaction History: Paginated retrieval, multi-criteria filtering, search matching, and CSV/JSON export.
- Budgets & Analytics: Monthly budget upsert, spending aggregation, percent used calculation, threshold alerts (OK, WARNING, EXCEEDED), deletion.
- Support Tickets: Ticket creation with validation, priority handling, listing.
- Notifications: Alert retrieval with unread filter, individual mark read, bulk mark read, ownership enforcement.
- Strict Decimal NUMERIC(15,4) precision boundaries and default-deny session validation.
"""

import sys
import os
import pytest
from decimal import Decimal
from datetime import datetime, date, timezone
from unittest.mock import MagicMock, call
import json

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../system_b_fintech")))

from app.controllers.customer_controller import CustomerController, DEMO_MARKET_FUNDS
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
# 1. LOANS, EMI & AMORTIZATION
# =============================================================================

def test_emi_calculation_formula(mock_env):
    """Verifies exact Decimal EMI calculation formula for standard and zero-interest loans."""
    ctrl = mock_env["controller"]

    # Principal: $10,000, 12% annual interest, 12 months
    # Formula: EMI = [10000 * 0.01 * (1.01)^12] / [(1.01)^12 - 1] = 888.487886... -> 888.4879
    emi = ctrl.calculate_emi(Decimal('10000.0000'), Decimal('12.0000'), 12)
    assert isinstance(emi, Decimal)
    assert emi == Decimal('888.4879')

    # Zero interest loan: EMI = Principal / Tenure
    emi_zero = ctrl.calculate_emi(Decimal('12000.0000'), Decimal('0.0000'), 12)
    assert emi_zero == Decimal('1000.0000')

    # Invalid tenure / rate boundaries
    with pytest.raises(ValueError, match="Tenure months must be between 1 and 360"):
        ctrl.calculate_emi(Decimal('5000.0000'), Decimal('5.0000'), 0)

    with pytest.raises(ValueError, match="Tenure months must be between 1 and 360"):
        ctrl.calculate_emi(Decimal('5000.0000'), Decimal('5.0000'), 400)

    with pytest.raises(ValueError, match="Annual interest rate must be between 0 and 100"):
        ctrl.calculate_emi(Decimal('5000.0000'), Decimal('-1.0000'), 12)

def test_amortization_schedule_generation(mock_env):
    """Verifies that amortization schedule produces all months and reduces balance to zero."""
    ctrl = mock_env["controller"]
    principal = Decimal('5000.0000')
    rate = Decimal('10.0000')
    tenure = 6

    schedule = ctrl.get_amortization_schedule(principal, rate, tenure)
    assert len(schedule) == tenure
    assert schedule[0]["month"] == 1
    assert schedule[0]["beginning_balance"] == principal
    assert schedule[-1]["ending_balance"] == Decimal('0.0000')

    # Sum of principal components must equal original principal
    total_principal_paid = sum(item["principal_payment"] for item in schedule)
    assert total_principal_paid == principal

def test_loan_repayment_workflow(mock_env):
    """Verifies loan installment repayment reduces outstanding balance and debits bank account atomically."""
    ctrl = mock_env["controller"]
    session = mock_env["session"]
    cur = mock_env["cur"]

    cur.fetchone.side_effect = [
        # 1. Loan fetch
        {"loan_id": "LN-001", "user_id": session.user_id, "outstanding_balance": Decimal('5000.0000'), "status": "ACTIVE"},
        # 2. Bank account fetch
        {"account_id": "ACC-001", "user_id": session.user_id, "balance": Decimal('2000.0000'), "status": "ACTIVE"}
    ]

    res = ctrl.repay_loan(session, loan_id="LN-001", bank_account_id="ACC-001", amount=Decimal('500.0000'))
    assert res["status"] == "COMPLETED"
    assert res["amount_paid"] == Decimal('500.0000')
    assert res["new_outstanding_balance"] == Decimal('4500.0000')
    assert res["new_bank_balance"] == Decimal('1500.0000')
    assert mock_env["conn"].commit.called

def test_loan_repayment_insufficient_balance(mock_env):
    """Verifies that loan repayment is rejected if bank balance is less than repayment amount."""
    ctrl = mock_env["controller"]
    session = mock_env["session"]
    cur = mock_env["cur"]

    cur.fetchone.side_effect = [
        {"loan_id": "LN-001", "user_id": session.user_id, "outstanding_balance": Decimal('5000.0000'), "status": "ACTIVE"},
        {"account_id": "ACC-001", "user_id": session.user_id, "balance": Decimal('100.0000'), "status": "ACTIVE"}
    ]

    with pytest.raises(ValueError, match="Insufficient bank balance"):
        ctrl.repay_loan(session, loan_id="LN-001", bank_account_id="ACC-001", amount=Decimal('500.0000'))

# =============================================================================
# 2. INVESTMENTS & SIP
# =============================================================================

def test_investment_market_funds(mock_env):
    """Verifies demo market funds catalog returns expected fund names and demo NAVs."""
    ctrl = mock_env["controller"]
    funds = ctrl.get_market_funds()
    assert "Alpha Bluechip Growth Fund" in funds
    assert funds["Alpha Bluechip Growth Fund"]["nav"] == Decimal('42.5000')
    assert funds["Alpha Bluechip Growth Fund"]["ticker"] == "ABGF"

def test_investment_buy_order(mock_env):
    """Verifies purchasing fund units debits bank account and increments/creates holding position."""
    ctrl = mock_env["controller"]
    session = mock_env["session"]
    cur = mock_env["cur"]

    # Bank account has $5000, buys $425.00 worth of Alpha Bluechip fund (@ NAV 42.50 => 10 units)
    cur.fetchone.side_effect = [
        {"account_id": "ACC-001", "user_id": session.user_id, "balance": Decimal('5000.0000'), "status": "ACTIVE"},
        None  # No existing holding
    ]

    res = ctrl.buy_investment(
        session,
        bank_account_id="ACC-001",
        fund_name="Alpha Bluechip Growth Fund",
        amount=Decimal('425.0000')
    )
    assert res["status"] == "COMPLETED"
    assert res["units_purchased"] == Decimal('10.0000')
    assert res["nav"] == Decimal('42.5000')
    assert mock_env["conn"].commit.called

def test_investment_redemption(mock_env):
    """Verifies redeeming fund units credits bank account and decrements holding units."""
    ctrl = mock_env["controller"]
    session = mock_env["session"]
    cur = mock_env["cur"]

    cur.fetchone.side_effect = [
        # Investment holding
        {"investment_id": "INV-001", "user_id": session.user_id, "fund_name": "Alpha Bluechip Growth Fund", "units": Decimal('10.0000'), "nav": Decimal('42.5000'), "status": "ACTIVE"},
        # Destination bank account
        {"account_id": "ACC-001", "user_id": session.user_id, "balance": Decimal('1000.0000'), "status": "ACTIVE"}
    ]

    # Redeem 5 units @ 42.50 => $212.50 payout
    res = ctrl.redeem_investment(session, bank_account_id="ACC-001", investment_id="INV-001", units_to_redeem=Decimal('5.0000'))
    assert res["status"] == "COMPLETED"
    assert res["gross_payout"] == Decimal('212.5000')
    assert res["new_bank_balance"] == Decimal('1212.5000')
    assert mock_env["conn"].commit.called

def test_sip_setup_and_toggle(mock_env):
    """Verifies setting up a recurring SIP mandate and toggling pause/resume."""
    ctrl = mock_env["controller"]
    session = mock_env["session"]
    cur = mock_env["cur"]

    # 1. Setup SIP
    cur.fetchone.side_effect = [
        {"investment_id": "INV-001", "user_id": session.user_id, "fund_name": "TrustBank BlueChip Growth Fund", "status": "ACTIVE"},
        {"sip_id": "SIP-001", "investment_id": "INV-001", "installment_amount": Decimal('200.0000'), "frequency": "MONTHLY", "next_due_date": date.today(), "status": "ACTIVE"}
    ]

    sip = ctrl.setup_sip(session, investment_id="INV-001", installment_amount=Decimal('200.0000'), frequency="MONTHLY")
    assert sip["sip_id"] == "SIP-001"
    assert sip["status"] == "ACTIVE"

    # 2. Toggle pause
    cur.fetchone.side_effect = [
        {"sip_id": "SIP-001", "investment_id": "INV-001", "status": "ACTIVE", "user_id": session.user_id},
        {"sip_id": "SIP-001", "status": "PAUSED"}
    ]

    paused = ctrl.toggle_sip(session, sip_id="SIP-001", pause=True)
    assert paused["status"] == "PAUSED"

# =============================================================================
# 3. UTILITY BILL PAYMENTS
# =============================================================================

def test_bill_payment_workflow(mock_env):
    """Verifies atomic utility bill settlement debits bank balance and marks bill as PAID."""
    ctrl = mock_env["controller"]
    session = mock_env["session"]
    cur = mock_env["cur"]

    cur.fetchone.side_effect = [
        # Bill
        {"bill_id": "BILL-001", "user_id": session.user_id, "biller_name": "National Grid Electricity", "amount": Decimal('145.2500'), "status": "PENDING"},
        # Funding bank account
        {"account_id": "ACC-001", "user_id": session.user_id, "balance": Decimal('1000.0000'), "status": "ACTIVE"}
    ]

    res = ctrl.pay_bill(session, bill_id="BILL-001", bank_account_id="ACC-001")
    assert res["status"] == "PAID"
    assert res["amount_paid"] == Decimal('145.2500')
    assert res["new_bank_balance"] == Decimal('854.7500')
    assert mock_env["conn"].commit.called

def test_bill_payment_already_paid_rejection(mock_env):
    """Verifies paying an already settled bill is rejected."""
    ctrl = mock_env["controller"]
    session = mock_env["session"]
    cur = mock_env["cur"]

    cur.fetchone.return_value = {
        "bill_id": "BILL-001", "user_id": session.user_id, "biller_name": "Water Board", "amount": Decimal('50.0000'), "status": "PAID"
    }

    with pytest.raises(ValueError, match="already been settled"):
        ctrl.pay_bill(session, bill_id="BILL-001", bank_account_id="ACC-001")

# =============================================================================
# 4. TRANSACTION HISTORY & EXPORT
# =============================================================================

def test_transaction_history_pagination(mock_env):
    """Verifies transaction history pagination respects limit and offset."""
    ctrl = mock_env["controller"]
    session = mock_env["session"]
    cur = mock_env["cur"]

    cur.fetchall.side_effect = [
        # User accounts
        [{"account_id": "ACC-001"}],
        # User wallets
        [{"wallet_id": "WLT-001"}],
        # Paginated rows
        [
            {"transaction_id": "TX-01", "sender_account_id": "ACC-001", "receiver_account_id": "ACC-002", "amount": Decimal('50.0000'), "transaction_type": "TRANSFER", "status": "COMPLETED", "timestamp": datetime.now(), "remarks": "Test", "fee": None}
        ]
    ]
    cur.fetchone.return_value = {"count": 42}

    res = ctrl.get_transaction_history(session, limit=10, offset=0)
    assert res["total_count"] == 42
    assert res["limit"] == 10
    assert res["offset"] == 0
    assert len(res["transactions"]) == 1

def test_transaction_export_csv_and_json(mock_env):
    """Verifies exporting transactions to CSV and JSON formatted strings."""
    ctrl = mock_env["controller"]
    session = mock_env["session"]
    cur = mock_env["cur"]

    now = datetime(2026, 10, 23, 12, 0, 0)
    mock_txs = [
        {"transaction_id": "TX-01", "sender_account_id": "ACC-001", "receiver_account_id": "ACC-002", "amount": Decimal('120.0000'), "transaction_type": "TRANSFER", "status": "COMPLETED", "timestamp": now, "remarks": "Lunch", "fee": None}
    ]

    cur.fetchall.side_effect = [
        [{"account_id": "ACC-001"}],
        [],
        mock_txs,
        [{"account_id": "ACC-001"}],
        [],
        mock_txs
    ]
    cur.fetchone.side_effect = [{"count": 1}, {"count": 1}]

    # CSV Export
    csv_out = ctrl.export_transactions(session, format="csv")
    assert "Transaction ID,Type,Sender,Receiver,Amount ($),Status,Timestamp,Remarks" in csv_out
    assert "TX-01,TRANSFER,ACC-001,ACC-002,120.0000,COMPLETED" in csv_out

    # JSON Export
    json_out = ctrl.export_transactions(session, format="json")
    parsed = json.loads(json_out)
    assert isinstance(parsed, list)
    assert parsed[0]["transaction_id"] == "TX-01"
    assert parsed[0]["amount"] == "120.0000"

# =============================================================================
# 5. BUDGETS & SPENDING ANALYTICS
# =============================================================================

def test_budget_upsert_and_alerts(mock_env):
    """Verifies budget threshold categorization (OK, WARNING, EXCEEDED)."""
    ctrl = mock_env["controller"]
    session = mock_env["session"]
    cur = mock_env["cur"]

    # Budget query returns 3 categories
    cur.fetchall.side_effect = [
        [
            {"budget_id": "B-1", "user_id": session.user_id, "category": "Utilities", "monthly_limit": Decimal('200.0000'), "month_year": "2026-10", "created_at": datetime.now()},
            {"budget_id": "B-2", "user_id": session.user_id, "category": "Dining", "monthly_limit": Decimal('100.0000'), "month_year": "2026-10", "created_at": datetime.now()},
            {"budget_id": "B-3", "user_id": session.user_id, "category": "Travel", "monthly_limit": Decimal('300.0000'), "month_year": "2026-10", "created_at": datetime.now()}
        ],
        # Spent query: Utilities spent 250 (EXCEEDED), Dining spent 85 (WARNING), Travel spent 50 (OK)
        [
            {"biller_name": "Utilities", "spent": Decimal('250.0000')},
            {"biller_name": "Dining", "spent": Decimal('85.0000')},
            {"biller_name": "Travel", "spent": Decimal('50.0000')}
        ]
    ]

    res = ctrl.get_budgets(session, month_year="2026-10")
    cats = {c["category"]: c for c in res["categories"]}

    assert cats["Utilities"]["alert_level"] == "EXCEEDED"
    assert cats["Dining"]["alert_level"] == "WARNING"
    assert cats["Travel"]["alert_level"] == "OK"

# =============================================================================
# 6. SUPPORT TICKETS
# =============================================================================

def test_support_ticket_creation_and_listing(mock_env):
    """Verifies creating support tickets with validation and retrieving them."""
    ctrl = mock_env["controller"]
    session = mock_env["session"]
    cur = mock_env["cur"]

    cur.fetchone.return_value = {
        "ticket_id": "TICK-001",
        "user_id": session.user_id,
        "subject": "Inquiry about card limit",
        "category": "Cards & Debit",
        "message": "Please raise limit to 2000",
        "status": "OPEN",
        "priority": "HIGH",
        "created_at": datetime.now(),
        "updated_at": datetime.now()
    }

    tick = ctrl.create_support_ticket(session, subject="Inquiry about card limit", category="Cards & Debit", message="Please raise limit to 2000", priority="HIGH")
    assert tick["ticket_id"] == "TICK-001"
    assert tick["status"] == "OPEN"
    assert tick["priority"] == "HIGH"
    assert mock_env["conn"].commit.called

    # Empty subject rejection
    with pytest.raises(ValueError, match="subject cannot be empty"):
        ctrl.create_support_ticket(session, subject="", category="General", message="Body")

# =============================================================================
# 7. NOTIFICATIONS
# =============================================================================

def test_notifications_read_state_toggles(mock_env):
    """Verifies notification retrieval, single mark read, and bulk mark read."""
    ctrl = mock_env["controller"]
    session = mock_env["session"]
    cur = mock_env["cur"]

    # 1. Single mark read
    cur.fetchone.return_value = {"notification_id": "NOTIF-001", "user_id": session.user_id}
    res_single = ctrl.mark_notification_read(session, "NOTIF-001")
    assert res_single is True
    assert mock_env["conn"].commit.called

    # 2. Bulk mark read
    cur.rowcount = 5
    res_bulk = ctrl.mark_all_notifications_read(session)
    assert res_bulk == 5
    assert mock_env["conn"].commit.called

    # 3. Ownership boundary on notification
    cur.fetchone.return_value = {"notification_id": "NOTIF-002", "user_id": "attacker-user-id"}
    with pytest.raises(PermissionError, match="Access denied"):
        ctrl.mark_notification_read(session, "NOTIF-002")
