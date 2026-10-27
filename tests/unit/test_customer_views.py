"""
Unit GUI Tests for Phase 15-B Customer Views
Verifies that ProfileView, AccountsView, CardsView, WalletView, and BeneficiariesView
instantiate cleanly, construct UI widgets, bind event handlers, and handle mock data.
"""

import sys
import os
import pytest
import tkinter as tk
from tkinter import ttk
from datetime import datetime, timezone
from decimal import Decimal
from unittest.mock import MagicMock, patch

root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
sys.path.insert(0, os.path.join(root_dir, "system_b_fintech"))

from app.controllers.auth_controller import SessionData
from app.ui.theme import Theme
from app.ui.views.profile_view import ProfileView
from app.ui.views.accounts_view import AccountsView
from app.ui.views.cards_view import CardsView
from app.ui.views.wallet_view import WalletView
from app.ui.views.beneficiaries_view import BeneficiariesView

import time

@pytest.fixture
def tk_root():
    """Provides isolated headless Tkinter root with bounded retry for transient Windows handle latency."""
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
        session_id="SESS-GUI-CUST-01",
        user_id="user-alice-uuid-001",
        username="alice",
        role_id="ROLE_CUSTOMER",
        role_name="Customer",
        permissions=["account:read", "account:write"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

def test_profile_view_widget_construction(tk_root, test_session):
    """Verifies ProfileView builds personal details fields and KYC submission form."""
    with patch("app.ui.views.profile_view.CustomerController") as mock_ctrl_cls:
        mock_ctrl = mock_ctrl_cls.return_value
        mock_ctrl.get_profile.return_value = {
            "user_id": test_session.user_id,
            "username": "alice",
            "full_name": "Alice Vance",
            "email": "alice@example.com",
            "phone_number": "+1-555-0101",
            "address": "742 Evergreen Terrace"
        }
        mock_ctrl.get_kyc_status.return_value = [
            {"document_type": "PASSPORT", "document_number": "P12345", "status": "VERIFIED"}
        ]

        view = ProfileView(tk_root, session=test_session)
        assert hasattr(view, "ent_name")
        assert hasattr(view, "ent_phone")
        assert hasattr(view, "ent_address")
        assert hasattr(view, "tree_kyc")
        assert view.ent_name.get() == "Alice Vance"
        assert view.ent_phone.get() == "+1-555-0101"
        assert "VERIFIED" in view.lbl_kyc_badge.cget("text")
        view.destroy()

def test_accounts_view_widget_construction(tk_root, test_session):
    """Verifies AccountsView builds summary metrics, filter dropdown, and ledger table."""
    with patch("app.ui.views.accounts_view.CustomerController") as mock_ctrl_cls:
        mock_ctrl = mock_ctrl_cls.return_value
        mock_ctrl.get_account_summary.return_value = {
            "total_balance": Decimal("10000.0000"),
            "total_accounts": 1,
            "active_accounts": 1,
            "frozen_accounts": 0,
            "accounts": []
        }
        mock_ctrl.get_accounts.return_value = [
            {
                "account_id": "ACC1023",
                "account_type": "SAVINGS",
                "bank_name": "TrustBank",
                "ifsc_code": "TB001",
                "balance": Decimal("10000.0000"),
                "status": "ACTIVE"
            }
        ]

        view = AccountsView(tk_root, session=test_session)
        assert hasattr(view, "tree")
        assert hasattr(view, "cb_filter")
        assert hasattr(view, "btn_freeze")
        assert hasattr(view, "btn_unfreeze")
        items = view.tree.get_children()
        assert len(items) == 1
        view.destroy()

def test_cards_view_widget_construction(tk_root, test_session):
    """Verifies CardsView renders virtual card widget with masked PAN and freeze button."""
    with patch("app.ui.views.cards_view.CustomerController") as mock_ctrl_cls:
        mock_ctrl = mock_ctrl_cls.return_value
        mock_ctrl.get_cards.return_value = [
            {
                "card_id": "CRD-ALICE-01",
                "card_network": "VISA",
                "card_last4": "4421",
                "expiry_date": "2028-12-31",
                "status": "ACTIVE",
                "daily_atm_limit": Decimal("1000.0000"),
                "daily_pos_limit": Decimal("5000.0000")
            }
        ]

        view = CardsView(tk_root, session=test_session)
        assert hasattr(view, "lbl_masked_pan")
        assert hasattr(view, "lbl_network")
        assert hasattr(view, "btn_freeze_card")
        assert view.lbl_masked_pan.cget("text") == "•••• •••• •••• 4421"
        assert view.lbl_network.cget("text") == "VISA"
        view.destroy()

def test_wallet_view_widget_construction(tk_root, test_session):
    """Verifies WalletView renders balance banner and topup, P2P, and cashout forms."""
    with patch("app.ui.views.wallet_view.CustomerController") as mock_ctrl_cls:
        mock_ctrl = mock_ctrl_cls.return_value
        mock_ctrl.get_wallet.return_value = {
            "wallet_id": "WLT-ALICE-01",
            "balance": Decimal("450.0000"),
            "status": "ACTIVE"
        }
        mock_ctrl.get_accounts.return_value = [
            {"account_id": "ACC1023", "account_type": "SAVINGS", "balance": Decimal("1000.0000"), "status": "ACTIVE"}
        ]

        view = WalletView(tk_root, session=test_session)
        assert hasattr(view, "lbl_wallet_bal")
        assert hasattr(view, "cb_topup_acc")
        assert hasattr(view, "ent_p2p_target")
        assert hasattr(view, "cb_cashout_acc")
        assert "$450.0000" in view.lbl_wallet_bal.cget("text")
        view.destroy()

def test_beneficiaries_view_widget_construction(tk_root, test_session):
    """Verifies BeneficiariesView renders payee table, add form, and quick-transfer shortcut."""
    with patch("app.ui.views.beneficiaries_view.CustomerController") as mock_ctrl_cls:
        mock_ctrl = mock_ctrl_cls.return_value
        mock_ctrl.get_beneficiaries.return_value = [
            {
                "beneficiary_id": "b-test-01",
                "beneficiary_name": "Bob Vance",
                "beneficiary_account_id": "ACC2045",
                "ifsc_code": "TB001",
                "status": "ACTIVE"
            }
        ]
        mock_ctrl.get_accounts.return_value = [
            {"account_id": "ACC1023", "account_type": "SAVINGS", "status": "ACTIVE"}
        ]

        view = BeneficiariesView(tk_root, session=test_session)
        assert hasattr(view, "tree")
        assert hasattr(view, "ent_add_name")
        assert hasattr(view, "ent_add_acc")
        assert hasattr(view, "ent_add_ifsc")
        assert hasattr(view, "cb_quick_from")
        assert hasattr(view, "ent_quick_amt")
        items = view.tree.get_children()
        assert len(items) == 1
        view.destroy()
