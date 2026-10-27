"""
Unit GUI Tests for Phase 15-C Advanced Retail & Wealth Views
Verifies that:
- LoansView, InvestmentsView, BillsView, HistoryView, BudgetsView, SupportView, and NotificationsView
  instantiate cleanly, build UI widgets, bind event handlers, and handle mock data.
- ProfessionalFinTechApp navigation factory correctly instantiates all 7 views for Customer role.
"""

import sys
import os
import pytest
import tkinter as tk
from tkinter import ttk
from datetime import datetime, date, timezone
from decimal import Decimal
from unittest.mock import MagicMock, patch

root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
sys.path.insert(0, os.path.join(root_dir, "system_b_fintech"))

from app.controllers.auth_controller import SessionData
from app.ui.theme import Theme
from app.ui.views.loans_view import LoansView
from app.ui.views.investments_view import InvestmentsView
from app.ui.views.bills_view import BillsView
from app.ui.views.history_view import HistoryView
from app.ui.views.budgets_view import BudgetsView
from app.ui.views.support_view import SupportView
from app.ui.views.notifications_view import NotificationsView
from app.ui.main_window import ProfessionalFinTechApp

import time

@pytest.fixture
def tk_root():
    """Provides isolated headless Tkinter root."""
    root = None
    for attempt in range(3):
        try:
            root = tk.Tk()
            break
        except tk.TclError:
            time.sleep(0.2)
    if root is None:
        root = tk.Tk()
    root.withdraw()
    style = ttk.Style(root)
    Theme.apply_ttk_styles(style)
    yield root
    try:
        root.destroy()
    except Exception:
        pass

@pytest.fixture
def test_session():
    return SessionData(
        session_id="SESS-GUI-CUST-15C",
        user_id="user-alice-uuid-001",
        username="alice",
        role_id="ROLE_CUSTOMER",
        role_name="Customer",
        permissions=["account:read", "account:write"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

def test_loans_view_construction(tk_root, test_session):
    """Verifies LoansView builds active loans table, amortization calculator, and repayment controls."""
    with patch("app.ui.views.loans_view.CustomerController") as mock_ctrl_cls:
        mock_ctrl = mock_ctrl_cls.return_value
        mock_ctrl.get_loans.return_value = [
            {
                "loan_id": "LN-1001",
                "loan_amount": Decimal("10000.0000"),
                "outstanding_balance": Decimal("8500.0000"),
                "interest_rate": Decimal("8.5000"),
                "status": "ACTIVE",
                "created_at": datetime.now()
            }
        ]
        mock_ctrl.get_accounts.return_value = [
            {"account_id": "ACC101", "balance": Decimal("5000.0000"), "status": "ACTIVE"}
        ]
        mock_ctrl.get_bank_accounts.return_value = [
            {"account_id": "ACC101", "balance": Decimal("5000.0000"), "status": "ACTIVE"}
        ]
        mock_ctrl.calculate_emi.return_value = Decimal("872.2000")

        view = LoansView(tk_root, session=test_session)
        assert hasattr(view, "tree_loans")
        assert hasattr(view, "cb_repay_acc")
        assert hasattr(view, "ent_repay_amt")
        assert hasattr(view, "ent_calc_p")
        assert hasattr(view, "ent_calc_r")
        assert hasattr(view, "ent_calc_n")

        # Check loan row populated
        children = view.tree_loans.get_children()
        assert len(children) == 1
        view.destroy()

def test_investments_view_construction(tk_root, test_session):
    """Verifies InvestmentsView builds portfolio stat pills, holdings tree, and SIP mandates table."""
    with patch("app.ui.views.investments_view.CustomerController") as mock_ctrl_cls:
        mock_ctrl = mock_ctrl_cls.return_value
        mock_ctrl.get_investments.return_value = {
            "total_portfolio_value": Decimal("4250.0000"),
            "positions_count": 1,
            "positions": [
                {
                    "investment_id": "INV-01",
                    "fund_name": "Alpha Bluechip Growth Fund",
                    "units": Decimal("100.0000"),
                    "nav": Decimal("42.5000"),
                    "current_value": Decimal("4250.0000"),
                    "status": "ACTIVE"
                }
            ]
        }
        mock_ctrl.get_sips.return_value = [
            {
                "sip_id": "SIP-01",
                "investment_id": "INV-01",
                "fund_name": "Alpha Bluechip Growth Fund",
                "installment_amount": Decimal("250.0000"),
                "frequency": "MONTHLY",
                "next_due_date": date.today(),
                "status": "ACTIVE"
            }
        ]
        mock_ctrl.get_accounts.return_value = [
            {"account_id": "ACC101", "balance": Decimal("5000.0000"), "status": "ACTIVE"}
        ]
        mock_ctrl.get_bank_accounts.return_value = [
            {"account_id": "ACC101", "balance": Decimal("5000.0000"), "status": "ACTIVE"}
        ]

        view = InvestmentsView(tk_root, session=test_session)
        assert hasattr(view, "tree_holdings")
        assert hasattr(view, "tree_sips")
        assert hasattr(view, "cb_buy_fund")
        assert hasattr(view, "cb_buy_acc")
        assert len(view.tree_holdings.get_children()) == 1
        assert len(view.tree_sips.get_children()) == 1
        view.destroy()

def test_bills_view_construction(tk_root, test_session):
    """Verifies BillsView builds summary metrics, bills table, and registration form."""
    with patch("app.ui.views.bills_view.CustomerController") as mock_ctrl_cls:
        mock_ctrl = mock_ctrl_cls.return_value
        mock_ctrl.get_bills.return_value = [
            {
                "bill_id": "BILL-101",
                "biller_name": "National Grid Electricity",
                "amount": Decimal("125.5000"),
                "due_date": date.today(),
                "status": "PENDING",
                "paid_at": None
            }
        ]
        mock_ctrl.get_bank_accounts.return_value = [
            {"account_id": "ACC101", "balance": Decimal("5000.0000"), "status": "ACTIVE"}
        ]

        view = BillsView(tk_root, session=test_session)
        assert hasattr(view, "tree_bills")
        assert hasattr(view, "btn_pay")
        assert hasattr(view, "cb_biller")
        assert hasattr(view, "ent_amt")
        assert len(view.tree_bills.get_children()) == 1
        view.destroy()

def test_history_view_construction(tk_root, test_session):
    """Verifies HistoryView builds search bar, type filter, ledger tree, and pagination controls."""
    with patch("app.ui.views.history_view.CustomerController") as mock_ctrl_cls:
        mock_ctrl = mock_ctrl_cls.return_value
        mock_ctrl.get_transaction_history.return_value = {
            "total_count": 1,
            "limit": 15,
            "offset": 0,
            "transactions": [
                {
                    "transaction_id": "TX-1001",
                    "sender_account_id": "ACC101",
                    "receiver_account_id": "ACC102",
                    "amount": Decimal("250.0000"),
                    "transaction_type": "TRANSFER",
                    "status": "COMPLETED",
                    "timestamp": datetime.now(),
                    "remarks": "Invoice settlement"
                }
            ]
        }

        view = HistoryView(tk_root, session=test_session)
        assert hasattr(view, "ent_search")
        assert hasattr(view, "cb_type")
        assert hasattr(view, "tree_tx")
        assert hasattr(view, "btn_prev")
        assert hasattr(view, "btn_next")
        assert len(view.tree_tx.get_children()) == 1
        view.destroy()

def test_budgets_view_construction(tk_root, test_session):
    """Verifies BudgetsView builds stat cards, category table, and budget entry form."""
    with patch("app.ui.views.budgets_view.CustomerController") as mock_ctrl_cls:
        mock_ctrl = mock_ctrl_cls.return_value
        mock_ctrl.get_budgets.return_value = {
            "month_year": "2026-10",
            "total_budget": Decimal("1500.0000"),
            "total_spent": Decimal("600.0000"),
            "total_remaining": Decimal("900.0000"),
            "categories": [
                {
                    "budget_id": "B-01",
                    "category": "Groceries & Food",
                    "monthly_limit": Decimal("600.0000"),
                    "spent": Decimal("320.5000"),
                    "remaining": Decimal("279.5000"),
                    "percent_used": 53.4,
                    "alert_level": "OK"
                }
            ]
        }

        view = BudgetsView(tk_root, session=test_session)
        assert hasattr(view, "tree_budgets")
        assert hasattr(view, "cb_cat")
        assert hasattr(view, "ent_limit")
        assert len(view.tree_budgets.get_children()) == 1
        view.destroy()

def test_support_view_construction(tk_root, test_session):
    """Verifies SupportView builds inquiry statistics, ticket list, and submission form."""
    with patch("app.ui.views.support_view.CustomerController") as mock_ctrl_cls:
        mock_ctrl = mock_ctrl_cls.return_value
        mock_ctrl.get_support_tickets.return_value = [
            {
                "ticket_id": "TICK-101",
                "subject": "Card replacement query",
                "category": "Cards & Debit Facilities",
                "priority": "MEDIUM",
                "status": "OPEN",
                "message": "When will my renewed debit card arrive?",
                "created_at": datetime.now()
            }
        ]

        view = SupportView(tk_root, session=test_session)
        assert hasattr(view, "tree_tickets")
        assert hasattr(view, "ent_subject")
        assert hasattr(view, "cb_cat")
        assert hasattr(view, "cb_prio")
        assert hasattr(view, "txt_msg")
        assert len(view.tree_tickets.get_children()) == 1
        view.destroy()

def test_notifications_view_construction(tk_root, test_session):
    """Verifies NotificationsView builds unread counter, alerts table, and read toggles."""
    with patch("app.ui.views.notifications_view.CustomerController") as mock_ctrl_cls:
        mock_ctrl = mock_ctrl_cls.return_value
        mock_ctrl.get_notifications.return_value = [
            {
                "notification_id": "NOTIF-01",
                "message": "Security Alert: New login from IP 192.168.1.55",
                "is_read": False,
                "created_at": datetime.now()
            }
        ]

        view = NotificationsView(tk_root, session=test_session)
        assert hasattr(view, "tree_notifs")
        assert hasattr(view, "chk_unread")
        assert hasattr(view, "btn_mark_single")
        assert len(view.tree_notifs.get_children()) == 1
        view.destroy()

def test_main_window_phase15c_view_switching(tk_root, test_session):
    """Verifies ProfessionalFinTechApp view factory instantiates all 7 Phase 15-C views."""
    mock_auth = MagicMock()
    mock_auth.validate_session.return_value = (True, test_session, "Session active")

    with patch("app.ui.views.loans_view.CustomerController"), \
         patch("app.ui.views.investments_view.CustomerController"), \
         patch("app.ui.views.bills_view.CustomerController"), \
         patch("app.ui.views.history_view.CustomerController"), \
         patch("app.ui.views.budgets_view.CustomerController"), \
         patch("app.ui.views.support_view.CustomerController"), \
         patch("app.ui.views.notifications_view.CustomerController"):

        app = ProfessionalFinTechApp(auth_controller=mock_auth)
        app.withdraw()
        app.current_session = test_session
        app.build_authenticated_shell()

        phase_15c_keys = ["loans", "investments", "bills", "history", "budgets", "support", "notifications"]
        for key in phase_15c_keys:
            app.navigate_to(key)
            assert app.active_view_key == key
            assert app.active_view_widget is not None

        app.destroy()
