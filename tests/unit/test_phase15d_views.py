"""
Unit GUI Tests for Phase 15-D Views: Operations, Compliance & Administration Portals
Verifies:
- OperationsView: KYC verification queue, support ticket queue, customer search bar,
  review actions, and treeview column bindings.
- ComplianceView: Fraud alert surveillance queue, triage action buttons,
  synthetic AML screening trigger button, and forensic detail panel.
- AdminView: User persona management table, suspend/reactivate buttons,
  searchable immutable audit log inspector with table filter, and safe configuration inspector popup.
All tests run headlessly with Tkinter fixtures and mocked controllers.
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
from app.ui.views.operations_view import OperationsView
from app.ui.views.compliance_view import ComplianceView
from app.ui.views.admin_view import AdminView

import time

@pytest.fixture
def tk_root():
    """Provides isolated headless Tkinter root window with bounded retry for transient Windows handle latency."""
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
def ops_session():
    return SessionData(
        session_id="SESS-GUI-OPS-01",
        user_id="user-ops-uuid",
        username="ops_sarah",
        role_id="ROLE_OPERATIONS",
        role_name="Operations",
        permissions=["kyc:review", "support:manage"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

@pytest.fixture
def comp_session():
    return SessionData(
        session_id="SESS-GUI-COMP-01",
        user_id="user-comp-uuid",
        username="analyst",
        role_id="ROLE_COMPLIANCE",
        role_name="Compliance",
        permissions=["aml:read", "alerts:write"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

@pytest.fixture
def admin_session():
    return SessionData(
        session_id="SESS-GUI-ADMIN-01",
        user_id="user-admin-uuid",
        username="admin",
        role_id="ROLE_ADMIN",
        role_name="Administrator",
        permissions=["system:admin"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )


# =============================================================================
# 1. OPERATIONS VIEW GUI TESTS
# =============================================================================

def test_operations_view_construction_and_widgets(tk_root, ops_session):
    """Verifies OperationsView builds KYC table, ticket table, and customer search elements."""
    with patch("app.ui.views.operations_view.OperationsController") as mock_ctrl_cls, \
         patch("app.ui.views.operations_view.DatabaseAdapter"):
        
        mock_ctrl = mock_ctrl_cls.return_value
        view = OperationsView(tk_root, session=ops_session)
        view.pack()
        view.update_idletasks()

        # Check KYC treeview columns
        assert hasattr(view, "tree_kyc")
        kyc_cols = view.tree_kyc["columns"]
        assert "kyc_id" in kyc_cols
        assert "username" in kyc_cols
        assert "doc_type" in kyc_cols
        assert "status" in kyc_cols

        # Check Support tickets treeview columns
        assert hasattr(view, "tree_tickets")
        tck_cols = view.tree_tickets["columns"]
        assert "ticket_id" in tck_cols
        assert "status" in tck_cols

        # Check Customer search elements
        assert hasattr(view, "ent_search")
        assert hasattr(view, "tree_search")
        search_cols = view.tree_search["columns"]
        assert "username" in search_cols
        assert "balance" in search_cols

def test_operations_view_kyc_review_requires_selection(tk_root, ops_session):
    """Verifies on_review_kyc displays warning when no row is selected in tree_kyc."""
    with patch("app.ui.views.operations_view.OperationsController"), \
         patch("app.ui.views.operations_view.DatabaseAdapter"), \
         patch("tkinter.messagebox.showwarning") as mock_warn:

        view = OperationsView(tk_root, session=ops_session)
        view.on_review_kyc("APPROVE")
        mock_warn.assert_called_once_with("Selection Required", "Please select a KYC submission row to review.")

def test_operations_view_ticket_update_requires_selection(tk_root, ops_session):
    """Verifies on_update_ticket displays warning when no ticket is selected in tree_tickets."""
    with patch("app.ui.views.operations_view.OperationsController"), \
         patch("app.ui.views.operations_view.DatabaseAdapter"), \
         patch("tkinter.messagebox.showwarning") as mock_warn:

        view = OperationsView(tk_root, session=ops_session)
        view.on_update_ticket("RESOLVED")
        mock_warn.assert_called_once_with("Selection Required", "Please select a support ticket from the table.")

def test_operations_view_customer_search_flow(tk_root, ops_session):
    """Verifies customer search invokes controller.search_customers and populates search treeview."""
    with patch("app.ui.views.operations_view.OperationsController") as mock_ctrl_cls, \
         patch("app.ui.views.operations_view.DatabaseAdapter"):

        mock_ctrl = mock_ctrl_cls.return_value
        mock_ctrl.search_customers.return_value = [
            {
                "username": "alice",
                "full_name": "Alice Smith",
                "email": "alice@test.com",
                "phone_number": "555-0101",
                "account_status": "ACTIVE",
                "kyc_status": "VERIFIED",
                "total_bank_accounts": 2,
                "aggregate_balance": Decimal("10500.25")
            }
        ]

        view = OperationsView(tk_root, session=ops_session)
        view.ent_search.insert(0, "alice")
        view.search_customers()

        mock_ctrl.search_customers.assert_called_once_with(ops_session, query="alice")
        children = view.tree_search.get_children()
        assert len(children) == 1
        item_vals = view.tree_search.item(children[0])["values"]
        assert "alice" in item_vals
        assert "VERIFIED" in item_vals


# =============================================================================
# 2. COMPLIANCE VIEW GUI TESTS
# =============================================================================

def test_compliance_view_construction_and_widgets(tk_root, comp_session):
    """Verifies ComplianceView builds alerts table, triage buttons, screening trigger, and details box."""
    with patch("app.ui.views.compliance_view.ComplianceController") as mock_ctrl_cls, \
         patch("app.ui.views.compliance_view.DatabaseAdapter"):

        view = ComplianceView(tk_root, session=comp_session)
        view.pack()
        view.update_idletasks()

        assert hasattr(view, "tree")
        cols = view.tree["columns"]
        assert "alert_id" in cols
        assert "rule" in cols
        assert "severity" in cols
        assert "status" in cols

        assert hasattr(view, "txt_details")
        assert hasattr(view, "lbl_triage_status")

def test_compliance_view_triage_requires_selection(tk_root, comp_session):
    """Verifies on_triage_alert displays warning when no alert is selected."""
    with patch("app.ui.views.compliance_view.ComplianceController"), \
         patch("app.ui.views.compliance_view.DatabaseAdapter"), \
         patch("tkinter.messagebox.showwarning") as mock_warn:

        view = ComplianceView(tk_root, session=comp_session)
        view.on_triage_alert("UNDER_INVESTIGATION")
        mock_warn.assert_called_once_with("Selection Required", "Please select an alert from the table to triage.")

def test_compliance_view_run_aml_screening_trigger(tk_root, comp_session):
    """Verifies run_aml_screening invokes screening prototype on controller and displays summary dialog."""
    with patch("app.ui.views.compliance_view.ComplianceController") as mock_ctrl_cls, \
         patch("app.ui.views.compliance_view.DatabaseAdapter"), \
         patch("tkinter.messagebox.showinfo") as mock_info:

        mock_ctrl = mock_ctrl_cls.return_value
        mock_ctrl.screen_transactions_for_aml.return_value = {
            "status": "COMPLETED",
            "scanned_transactions": 25,
            "new_alerts_created": 2,
            "high_value_threshold": "50000.0000"
        }

        view = ComplianceView(tk_root, session=comp_session)
        view.run_aml_screening()

        mock_ctrl.screen_transactions_for_aml.assert_called_once_with(comp_session)
        mock_info.assert_called_once()
        dialog_args = mock_info.call_args[0]
        assert "AML Screening Finished" in dialog_args[0]
        assert "25" in dialog_args[1]
        assert "2" in dialog_args[1]


# =============================================================================
# 3. ADMIN VIEW GUI TESTS
# =============================================================================

def test_admin_view_construction_and_widgets(tk_root, admin_session):
    """Verifies AdminView builds personas table, suspend/reactivate buttons, audit table, and config inspector."""
    with patch("app.ui.views.admin_view.AdminController") as mock_ctrl_cls, \
         patch("app.ui.views.admin_view.DatabaseAdapter"):

        view = AdminView(tk_root, session=admin_session)
        view.pack()
        view.update_idletasks()

        # Users table
        assert hasattr(view, "tree_users")
        u_cols = view.tree_users["columns"]
        assert "username" in u_cols
        assert "role" in u_cols
        assert "status" in u_cols

        # Audit logs table
        assert hasattr(view, "tree_audit")
        assert hasattr(view, "tbl_filter_var")
        assert hasattr(view, "cb_tbl")
        a_cols = view.tree_audit["columns"]
        assert "log_id" in a_cols
        assert "operation" in a_cols
        assert "table" in a_cols

def test_admin_view_suspend_requires_selection(tk_root, admin_session):
    """Verifies on_suspend_user warns if no user is selected in table."""
    with patch("app.ui.views.admin_view.AdminController"), \
         patch("app.ui.views.admin_view.DatabaseAdapter"), \
         patch("tkinter.messagebox.showwarning") as mock_warn:

        view = AdminView(tk_root, session=admin_session)
        view.on_suspend_user()
        mock_warn.assert_called_once_with("Selection Required", "Please select a user to suspend.")

def test_admin_view_reactivate_requires_selection(tk_root, admin_session):
    """Verifies on_reactivate_user warns if no user is selected in table."""
    with patch("app.ui.views.admin_view.AdminController"), \
         patch("app.ui.views.admin_view.DatabaseAdapter"), \
         patch("tkinter.messagebox.showwarning") as mock_warn:

        view = AdminView(tk_root, session=admin_session)
        view.on_reactivate_user()
        mock_warn.assert_called_once_with("Selection Required", "Please select a user to reactivate.")

def test_admin_view_show_config_inspector_modal(tk_root, admin_session):
    """Verifies show_config_inspector fetches configuration and displays safe non-secret settings modal."""
    with patch("app.ui.views.admin_view.AdminController") as mock_ctrl_cls, \
         patch("app.ui.views.admin_view.DatabaseAdapter"):

        mock_ctrl = mock_ctrl_cls.return_value
        mock_ctrl.get_system_configuration.return_value = {
            "environment": "test",
            "session_timeout_seconds": 43200,
            "password_hashing_algorithm": "PBKDF2-HMAC-SHA256",
            "redacted_fields": ["DATABASE_PASSWORD", "ETP_JWT_SECRET"]
        }

        view = AdminView(tk_root, session=admin_session)
        view.show_config_inspector()

        mock_ctrl.get_system_configuration.assert_called_once_with(admin_session)
