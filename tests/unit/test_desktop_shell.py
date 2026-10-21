"""
Unit and Integration Tests for FinTech Desktop Shell & Navigation Framework (Subphase 15.5)
Validates theme definitions, shell initialization, role-based menu generation,
access boundary enforcement, login flow, and logout session invalidation.
"""

import sys
import os
import pytest
import tkinter as tk
from datetime import datetime, timezone

# Add system_b_fintech and scripts to path
root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
sys.path.insert(0, os.path.join(root_dir, "system_b_fintech"))
sys.path.insert(0, os.path.join(root_dir, "scripts"))

from app.ui.theme import Theme
from app.ui.main_window import ProfessionalFinTechApp
from app.controllers.auth_controller import AuthController, SessionData
from seed_fintech_data import get_demo_credentials
from app.config import get_db_url
import psycopg2

@pytest.fixture
def tk_root():
    """Provides an isolated, withdrawn Tkinter root window for headless testing."""
    root = tk.Tk()
    root.withdraw()
    yield root
    try:
        root.destroy()
    except Exception:
        pass

@pytest.fixture
def session_cleanup():
    """Tracks session IDs and ensures they are deleted on teardown."""
    sessions = []
    yield sessions
    if sessions:
        conn = psycopg2.connect(get_db_url())
        with conn.cursor() as cur:
            cur.execute("DELETE FROM sessions WHERE session_id = ANY(%s);", (sessions,))
            conn.commit()
        conn.close()

def test_theme_tokens_and_role_badges():
    """Verify theme palette, font tokens, and role badge definitions exist."""
    assert Theme.BG_MAIN == "#11111B"
    assert Theme.BG_CARD == "#1E1E2E"
    assert Theme.ACCENT_PRIMARY == "#89B4FA"
    assert Theme.SUCCESS == "#A6E3A1"
    assert Theme.DANGER == "#F38BA8"
    assert Theme.WARNING == "#F9E2AF"
    assert Theme.PURPLE == "#CBA6F7"

    for role in ["Customer", "Operations", "Compliance", "Administrator"]:
        badge = Theme.get_role_badge_config(role)
        assert "fg" in badge
        assert "bg" in badge
        assert "label" in badge
        assert "icon" in badge

def test_shell_initialization_unauthenticated(tk_root):
    """Verify shell starts in unauthenticated state showing LoginView."""
    app = ProfessionalFinTechApp()
    app.withdraw()
    try:
        assert app.current_session is None
        assert app.login_container is not None
        assert app.shell_container is None
        assert hasattr(app, "login_view")
    finally:
        app.destroy()

def test_shell_role_menu_generation():
    """Verify role-based menu generation populates appropriate items per persona."""
    app = ProfessionalFinTechApp()
    app.withdraw()
    try:
        # 1. Customer Menu
        app.current_session = SessionData(
            session_id="SESS-TEST-1", user_id="u1", username="alice",
            role_id="R1", role_name="Customer", permissions=[],
            ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
        )
        cust_items = [k for k, l, i in app.get_menu_items_for_role()]
        assert "dashboard" in cust_items
        assert "transfers" in cust_items
        assert "cards" in cust_items
        assert "wallets" in cust_items
        assert "admin_portal" not in cust_items
        assert "compliance_portal" not in cust_items
        assert "operations_portal" not in cust_items

        # 2. Operations Menu
        app.current_session.role_name = "Operations"
        ops_items = [k for k, l, i in app.get_menu_items_for_role()]
        assert "dashboard" in ops_items
        assert "operations_portal" in ops_items
        assert "transfers" not in ops_items
        assert "admin_portal" not in ops_items

        # 3. Compliance Menu
        app.current_session.role_name = "Compliance"
        comp_items = [k for k, l, i in app.get_menu_items_for_role()]
        assert "dashboard" in comp_items
        assert "compliance_portal" in comp_items
        assert "transfers" not in comp_items
        assert "admin_portal" not in comp_items

        # 4. Administrator Menu
        app.current_session.role_name = "Administrator"
        admin_items = [k for k, l, i in app.get_menu_items_for_role()]
        assert "dashboard" in admin_items
        assert "admin_portal" in admin_items
        assert "compliance_portal" not in admin_items
    finally:
        app.destroy()

def test_shell_authorization_boundaries():
    """Verify is_authorized_for_view prevents cross-role view navigation."""
    app = ProfessionalFinTechApp()
    app.withdraw()
    try:
        # Customer Role
        app.current_session = SessionData(
            session_id="SESS-TEST-2", user_id="u2", username="bob",
            role_id="R1", role_name="Customer", permissions=[],
            ip_address="127.0.0.1", login_time=datetime.now(timezone.utc)
        )
        assert app.is_authorized_for_view("dashboard") is True
        assert app.is_authorized_for_view("transfers") is True
        assert app.is_authorized_for_view("admin_portal") is False
        assert app.is_authorized_for_view("compliance_portal") is False
        assert app.is_authorized_for_view("operations_portal") is False

        # Compliance Role
        app.current_session.role_name = "Compliance"
        assert app.is_authorized_for_view("compliance_portal") is True
        assert app.is_authorized_for_view("admin_portal") is False
        assert app.is_authorized_for_view("operations_portal") is False

        # Operations Role
        app.current_session.role_name = "Operations"
        assert app.is_authorized_for_view("operations_portal") is True
        assert app.is_authorized_for_view("admin_portal") is False
        assert app.is_authorized_for_view("compliance_portal") is False

        # Administrator Role
        app.current_session.role_name = "Administrator"
        assert app.is_authorized_for_view("admin_portal") is True
    finally:
        app.destroy()

def test_shell_login_and_logout_lifecycle(session_cleanup):
    """Verify authenticating transitions shell to authenticated state and logout invalidates session."""
    auth = AuthController()
    creds = get_demo_credentials()

    # Authenticate via controller
    ok, session, _ = auth.authenticate("alice", creds["customer"])
    assert ok is True
    session_cleanup.append(session.session_id)

    app = ProfessionalFinTechApp(auth_controller=auth)
    app.withdraw()
    try:
        # Trigger login success
        app.on_login_success(session)
        assert app.current_session is not None
        assert app.current_session.username == "alice"
        assert app.shell_container is not None
        assert app.login_container is None
        assert app.active_view_key == "dashboard"

        # Verify navigation to transfers
        app.navigate_to("transfers")
        assert app.active_view_key == "transfers"

        # Verify unauthorized navigation triggers access denied
        app.navigate_to("admin_portal")
        assert app.active_view_key == "transfers"  # Stays on transfers or shows access denied frame

        # Trigger logout
        app.logout()
        assert app.current_session is None
        assert app.login_container is not None

        # Verify session is marked LOGGED_OUT in DB
        conn = psycopg2.connect(get_db_url())
        with conn.cursor() as cur:
            cur.execute("SELECT status FROM sessions WHERE session_id = %s;", (session.session_id,))
            status = cur.fetchone()[0]
            assert status == "LOGGED_OUT"
        conn.close()
    finally:
        app.destroy()
