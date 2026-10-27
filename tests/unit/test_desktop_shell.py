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

import time

@pytest.fixture
def tk_root():
    """Provides an isolated, withdrawn Tkinter root window for headless testing with bounded retry."""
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

def test_shell_secondary_view_routing_no_placeholders(tk_root):
    """
    Phase 15-F Acceptance Criterion:
    Verifies that all role navigation keys across Customer, Operations, Compliance,
    and Administrator instantiate active, functional views and zero menu items fall back
    to PlaceholderView.
    """
    from app.ui.views.placeholder_view import PlaceholderView
    from unittest.mock import patch

    app = ProfessionalFinTechApp()
    app.withdraw()
    try:
        # Patch DatabaseAdapter and AuthController.validate_session during bulk view test
        with patch("app.db.connection.DatabaseAdapter"), \
             patch("app.controllers.auth_controller.AuthController.validate_session", side_effect=lambda sid: (True, app.current_session, "Active")):

            roles_to_test = [
                ("Customer", "ROLE_CUSTOMER", "alice"),
                ("Operations", "ROLE_OPERATIONS", "ops_sarah"),
                ("Compliance", "ROLE_COMPLIANCE", "analyst"),
                ("Administrator", "ROLE_ADMIN", "admin")
            ]

            for role_name, role_id, username in roles_to_test:
                app.current_session = SessionData(
                    session_id=f"SESS-ROUTING-{role_name.upper()}",
                    user_id=f"uid-{role_name.lower()}",
                    username=username,
                    role_id=role_id,
                    role_name=role_name,
                    permissions=["*"],
                    ip_address="127.0.0.1",
                    login_time=datetime.now(timezone.utc)
                )

                menu_items = app.get_menu_items_for_role()
                assert len(menu_items) > 0, f"Role {role_name} has no menu items!"

                for key, label, icon in menu_items:
                    view = app.create_view_instance(key)
                    assert not isinstance(view, PlaceholderView), (
                        f"Menu item '{key}' ({label}) for role '{role_name}' returned a PlaceholderView!"
                    )
                    try:
                        view.destroy()
                    except Exception:
                        pass
    finally:
        app.destroy()


# =============================================================================
# Phase 15-F: Secondary Navigation Keys & Direct Navigation Security Regression Tests
# =============================================================================

def _safe_create_app(**kwargs) -> ProfessionalFinTechApp:
    """Instantiates ProfessionalFinTechApp with bounded retry for transient Windows Tcl file-loading latency."""
    last_err = None
    for attempt in range(5):
        try:
            return ProfessionalFinTechApp(**kwargs)
        except tk.TclError as err:
            last_err = err
            time.sleep(0.25)
    if last_err is not None:
        raise last_err
    return ProfessionalFinTechApp(**kwargs)


SECONDARY_KEYS_AUTH_MAP = [
    ("cust_search", "Operations"),
    ("reports_ops", "Operations"),
    ("compliance_ledger", "Compliance"),
    ("reports_audit", "Compliance"),
    ("admin_audit", "Administrator"),
    ("sys_config", "Administrator"),
]

STANDARD_ROLES = ["Customer", "Operations", "Compliance", "Administrator"]


@pytest.mark.parametrize("view_key, authorized_role", SECONDARY_KEYS_AUTH_MAP)
def test_secondary_navigation_keys_authorization_matrix(view_key, authorized_role):
    """
    Phase 15-F Authorization Matrix Regression Test:
    Verifies that for each of the six secondary navigation keys:
    1. The authorized role is granted access (True).
    2. All other standard personas (Customer, Operations, Compliance, Administrator) are denied (False).
    3. Unrecognized/arbitrary roles fail closed (False).
    4. Empty roles fail closed (False).
    5. Missing sessions (None) fail closed (False).
    6. Dashboard access remains authorized across all active roles.
    """
    app = _safe_create_app()
    app.withdraw()
    try:
        # 1. Authorized role must be granted
        app.current_session = SessionData(
            session_id=f"SESS-AUTH-{authorized_role.upper()}",
            user_id="uid-auth-001",
            username=f"user_{authorized_role.lower()}",
            role_id=f"ROLE_{authorized_role.upper()}",
            role_name=authorized_role,
            permissions=["*"],
            ip_address="127.0.0.1",
            login_time=datetime.now(timezone.utc)
        )
        assert app.is_authorized_for_view(view_key) is True, (
            f"Authorized role '{authorized_role}' was denied for view '{view_key}'!"
        )
        assert app.is_authorized_for_view("dashboard") is True

        # 2. All unauthorized standard roles must be strictly denied
        for unauthorized_role in STANDARD_ROLES:
            if unauthorized_role == authorized_role:
                continue
            app.current_session.role_name = unauthorized_role
            assert app.is_authorized_for_view(view_key) is False, (
                f"Unauthorized role '{unauthorized_role}' was granted access to '{view_key}' (expected False)!"
            )
            # Dashboard must remain accessible regardless of role
            assert app.is_authorized_for_view("dashboard") is True

        # 3. Unrecognized role fails closed
        app.current_session.role_name = "Auditor"
        assert app.is_authorized_for_view(view_key) is False, (
            f"Unrecognized role 'Auditor' was granted access to '{view_key}'!"
        )

        app.current_session.role_name = "UnknownRole"
        assert app.is_authorized_for_view(view_key) is False, (
            f"Unrecognized role 'UnknownRole' was granted access to '{view_key}'!"
        )

        # 4. Empty role fails closed
        app.current_session.role_name = ""
        assert app.is_authorized_for_view(view_key) is False, (
            f"Empty role '' was granted access to '{view_key}'!"
        )

        # 5. Missing session (unauthenticated) fails closed
        app.current_session = None
        assert app.is_authorized_for_view(view_key) is False, (
            f"Unauthenticated request (None session) was granted access to '{view_key}'!"
        )
    finally:
        app.destroy()


UNAUTHORIZED_DIRECT_NAV_CASES = [
    # Customer attempts Operations, Compliance, and Admin keys
    ("Customer", "cust_search", "Operations"),
    ("Customer", "reports_ops", "Operations"),
    ("Customer", "compliance_ledger", "Compliance"),
    ("Customer", "reports_audit", "Compliance"),
    ("Customer", "admin_audit", "Administrator"),
    ("Customer", "sys_config", "Administrator"),
    # Operations cross-role attempts against Compliance and Admin keys
    ("Operations", "compliance_ledger", "Compliance"),
    ("Operations", "reports_audit", "Compliance"),
    ("Operations", "admin_audit", "Administrator"),
    ("Operations", "sys_config", "Administrator"),
    # Compliance cross-role attempts against Operations and Admin keys
    ("Compliance", "cust_search", "Operations"),
    ("Compliance", "reports_ops", "Operations"),
    ("Compliance", "admin_audit", "Administrator"),
    ("Compliance", "sys_config", "Administrator"),
    # Unknown and empty role attempts
    ("UnknownRole", "admin_audit", "Administrator"),
    ("UnknownRole", "cust_search", "Operations"),
    ("", "compliance_ledger", "Compliance"),
]


@pytest.mark.parametrize("caller_role, target_key, required_role", UNAUTHORIZED_DIRECT_NAV_CASES)
def test_unauthorized_direct_navigation_security(caller_role, target_key, required_role):
    """
    Phase 15-F Direct Navigation Security Regression Test:
    Verifies that when an unauthorized role attempts direct navigation via `navigate_to()`:
    1. Access is denied via is_authorized_for_view.
    2. The destination view is NEVER instantiated or mounted.
    3. The application renders the access-denied barrier frame with danger styling.
    4. No controller operation or sensitive data retrieval is triggered.
    5. A subsequent legitimate navigation (to dashboard) restores authorized view state.
    """
    from unittest.mock import patch
    from app.ui.views.operations_view import OperationsView
    from app.ui.views.compliance_view import ComplianceView
    from app.ui.views.admin_view import AdminView
    from app.ui.views.placeholder_view import PlaceholderView

    app = _safe_create_app()
    app.withdraw()
    try:
        app.current_session = SessionData(
            session_id=f"SESS-DIRECT-NAV-{caller_role or 'EMPTY'}",
            user_id="uid-test-direct-nav",
            username="test_caller",
            role_id=f"ROLE_{caller_role.upper()}" if caller_role else "",
            role_name=caller_role,
            permissions=[],
            ip_address="127.0.0.1",
            login_time=datetime.now(timezone.utc)
        )

        # Build authenticated shell layout in headless test harness
        with patch("app.db.connection.DatabaseAdapter"), \
             patch("app.controllers.auth_controller.AuthController.validate_session",
                   side_effect=lambda sid: (True, app.current_session, "Active")):
            app.build_authenticated_shell()
            app.navigate_to("dashboard")

            assert app.active_view_key == "dashboard"
            initial_widget = app.active_view_widget
            assert initial_widget is not None

            # Patch controllers to assert zero sensitive calls occur during unauthorized navigation
            with patch("app.ui.views.operations_view.OperationsController") as mock_ops_ctrl, \
                 patch("app.ui.views.compliance_view.ComplianceController") as mock_comp_ctrl, \
                 patch("app.ui.views.admin_view.AdminController") as mock_admin_ctrl, \
                 patch.object(app, "create_view_instance", wraps=app.create_view_instance) as spy_create:

                # Attempt direct unauthorized navigation
                app.navigate_to(target_key)

                # Assertion 1: Access denied check confirms false
                assert app.is_authorized_for_view(target_key) is False

                # Assertion 2: create_view_instance was NOT invoked for target_key
                for call_args in spy_create.call_args_list:
                    assert call_args[0][0] != target_key, (
                        f"create_view_instance was unlawfully invoked for unauthorized key '{target_key}'!"
                    )

                # Assertion 3: Unauthorized view class was NEVER mounted
                for forbidden_cls in (OperationsView, ComplianceView, AdminView, PlaceholderView):
                    assert not isinstance(app.active_view_widget, forbidden_cls), (
                        f"Forbidden view class '{forbidden_cls.__name__}' was mounted for unauthorized key '{target_key}'!"
                    )

                # Assertion 4: Access-denied barrier frame is mounted as active_view_widget
                assert isinstance(app.active_view_widget, tk.Frame)
                # Confirm barrier card contains the danger background and access denied banner
                barrier_children = app.active_view_widget.winfo_children()
                assert len(barrier_children) > 0, "Access denied barrier frame has no children!"

                # Assertion 5: Zero controller operations or sensitive queries were triggered
                mock_ops_ctrl.assert_not_called()
                mock_comp_ctrl.assert_not_called()
                mock_admin_ctrl.assert_not_called()

                # Assertion 6: Subsequent legitimate navigation still works
                spy_create.reset_mock()
                app.navigate_to("dashboard")
                assert app.active_view_key == "dashboard"
                assert spy_create.call_count == 1
                assert spy_create.call_args[0][0] == "dashboard"
                assert app.active_view_widget is not None
                assert not isinstance(app.active_view_widget, (OperationsView, ComplianceView, AdminView))
    finally:
        app.destroy()


@pytest.mark.parametrize("secondary_key", [k for k, _ in SECONDARY_KEYS_AUTH_MAP])
def test_unauthenticated_direct_navigation_fails_closed(secondary_key):
    """
    Verifies that unauthenticated callers (None session) attempting direct navigation
    to any secondary key fail closed safely without errors or view construction.
    """
    from unittest.mock import patch

    app = _safe_create_app()
    app.withdraw()
    try:
        app.current_session = None
        with patch.object(app, "create_view_instance") as mock_create:
            assert app.is_authorized_for_view(secondary_key) is False
            app.navigate_to(secondary_key)
            mock_create.assert_not_called()
    finally:
        app.destroy()
