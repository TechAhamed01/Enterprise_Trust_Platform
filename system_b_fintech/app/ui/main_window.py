"""
Professional FinTech Desktop Shell & Navigation Framework
Main application window providing top header, role-based sidebar navigation,
view manager, session lifecycle integration, and access boundary enforcement.
"""

import tkinter as tk
from tkinter import ttk, messagebox
from typing import Optional, Dict, Any, List

from app.ui.theme import Theme
from app.controllers.auth_controller import AuthController, SessionData
from app.ui.views.login_view import LoginView
from app.ui.views.dashboard_view import DashboardView
from app.ui.views.transfer_view import TransferView
from app.ui.views.compliance_view import ComplianceView
from app.ui.views.admin_view import AdminView
from app.ui.views.operations_view import OperationsView
from app.ui.views.profile_view import ProfileView
from app.ui.views.accounts_view import AccountsView
from app.ui.views.cards_view import CardsView
from app.ui.views.wallet_view import WalletView
from app.ui.views.beneficiaries_view import BeneficiariesView
from app.ui.views.loans_view import LoansView
from app.ui.views.investments_view import InvestmentsView
from app.ui.views.bills_view import BillsView
from app.ui.views.history_view import HistoryView
from app.ui.views.budgets_view import BudgetsView
from app.ui.views.support_view import SupportView
from app.ui.views.notifications_view import NotificationsView
from app.ui.views.placeholder_view import PlaceholderView

class ProfessionalFinTechApp(tk.Tk):
    def __init__(self, auth_controller: Optional[AuthController] = None):
        super().__init__()
        self.title("Enterprise Trust Platform — TrustBank FinTech Terminal")
        self.geometry("1180x760")
        self.minsize(980, 640)
        self.configure(bg=Theme.BG_MAIN)

        self.auth = auth_controller or AuthController()
        self.current_session: Optional[SessionData] = None
        self.active_view_key: Optional[str] = None
        self.nav_buttons: Dict[str, tk.Button] = {}

        # Setup ttk styles
        self.style = ttk.Style(self)
        Theme.apply_ttk_styles(self.style)

        # Root container frames
        self.login_container: Optional[tk.Frame] = None
        self.shell_container: Optional[tk.Frame] = None
        self.header_frame: Optional[tk.Frame] = None
        self.body_frame: Optional[tk.Frame] = None
        self.sidebar_frame: Optional[tk.Frame] = None
        self.content_frame: Optional[tk.Frame] = None
        self.active_view_widget: Optional[tk.Widget] = None

        # Start in unauthenticated state (Login screen)
        self.show_login_screen()

    def show_login_screen(self):
        """Displays the login screen and clears all active shell views."""
        if self.shell_container:
            self.shell_container.destroy()
            self.shell_container = None

        self.login_container = tk.Frame(self, bg=Theme.BG_MAIN)
        self.login_container.pack(fill=tk.BOTH, expand=True)

        self.login_view = LoginView(
            self.login_container,
            auth_controller=self.auth,
            on_login_success=self.on_login_success
        )
        self.login_view.pack(fill=tk.BOTH, expand=True)

    def on_login_success(self, session: SessionData):
        """Handles successful authentication, transitions shell, and opens Dashboard."""
        self.current_session = session
        if self.login_container:
            self.login_container.destroy()
            self.login_container = None

        self.build_authenticated_shell()
        self.navigate_to("dashboard")

    def build_authenticated_shell(self):
        """Builds top header bar, left navigation sidebar, and main content area."""
        self.shell_container = tk.Frame(self, bg=Theme.BG_MAIN)
        self.shell_container.pack(fill=tk.BOTH, expand=True)

        # -------------------------------------------------------------
        # 1. TOP HEADER BAR
        # -------------------------------------------------------------
        self.header_frame = tk.Frame(
            self.shell_container,
            bg=Theme.BG_HEADER,
            height=60,
            padx=20,
            pady=10,
            highlightthickness=1,
            highlightbackground=Theme.BORDER_COLOR
        )
        self.header_frame.pack(side=tk.TOP, fill=tk.X)

        # Header Left: Brand Logo & Title
        left_box = tk.Frame(self.header_frame, bg=Theme.BG_HEADER)
        left_box.pack(side=tk.LEFT, fill=tk.Y)

        lbl_logo = tk.Label(
            left_box,
            text="🏦 TrustBank",
            font=Theme.FONT_TITLE,
            bg=Theme.BG_HEADER,
            fg=Theme.ACCENT_PRIMARY
        )
        lbl_logo.pack(side=tk.LEFT, padx=(0, 10))

        env_badge = tk.Label(
            left_box,
            text=" DEV / DEMO ",
            font=Theme.FONT_BADGE,
            bg=Theme.WARNING_BG,
            fg=Theme.WARNING,
            padx=6,
            pady=2,
            highlightthickness=1,
            highlightbackground=Theme.WARNING
        )
        env_badge.pack(side=tk.LEFT)

        # Header Right: Active Persona Profile Card & Logout
        right_box = tk.Frame(self.header_frame, bg=Theme.BG_HEADER)
        right_box.pack(side=tk.RIGHT, fill=tk.Y)

        if self.current_session:
            role_cfg = Theme.get_role_badge_config(self.current_session.role_name)

            # Active status dot
            lbl_dot = tk.Label(
                right_box,
                text="● ACTIVE",
                font=Theme.FONT_BADGE,
                bg=Theme.BG_HEADER,
                fg=Theme.SUCCESS
            )
            lbl_dot.pack(side=tk.LEFT, padx=(0, 14))

            # Role badge pill
            role_badge = tk.Label(
                right_box,
                text=f" {role_cfg['icon']} {role_cfg['label']} ",
                font=Theme.FONT_BADGE,
                bg=role_cfg["bg"],
                fg=role_cfg["fg"],
                padx=8,
                pady=3,
                highlightthickness=1,
                highlightbackground=role_cfg["fg"]
            )
            role_badge.pack(side=tk.LEFT, padx=(0, 10))

            # Username Pill
            user_pill = tk.Label(
                right_box,
                text=f"👤 {self.current_session.username}",
                font=Theme.FONT_BODY_BOLD,
                bg=Theme.BG_CARD_ALT,
                fg=Theme.TEXT_PRIMARY,
                padx=10,
                pady=3,
                highlightthickness=1,
                highlightbackground=Theme.BORDER_COLOR
            )
            user_pill.pack(side=tk.LEFT, padx=(0, 10))

            # IP indicator
            lbl_ip = tk.Label(
                right_box,
                text=f"IP: {self.current_session.ip_address}",
                font=Theme.FONT_SMALL,
                bg=Theme.BG_HEADER,
                fg=Theme.TEXT_DIM
            )
            lbl_ip.pack(side=tk.LEFT, padx=(0, 14))

        # Logout Button
        btn_logout = tk.Button(
            right_box,
            text="⏻ Sign Out",
            command=self.logout,
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.DANGER_BG,
            fg=Theme.DANGER,
            activebackground=Theme.DANGER,
            activeforeground=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=12,
            pady=4,
            cursor="hand2"
        )
        btn_logout.pack(side=tk.LEFT)

        # -------------------------------------------------------------
        # 2. BODY CONTAINER (SIDEBAR + MAIN CONTENT)
        # -------------------------------------------------------------
        self.body_frame = tk.Frame(self.shell_container, bg=Theme.BG_MAIN)
        self.body_frame.pack(side=tk.TOP, fill=tk.BOTH, expand=True)

        # Left Sidebar
        self.sidebar_frame = tk.Frame(
            self.body_frame,
            bg=Theme.BG_SIDEBAR,
            width=240,
            padx=12,
            pady=16,
            highlightthickness=1,
            highlightbackground=Theme.BORDER_COLOR
        )
        self.sidebar_frame.pack(side=tk.LEFT, fill=tk.Y)
        self.sidebar_frame.pack_propagate(False)

        # Right Main Content
        self.content_frame = tk.Frame(self.body_frame, bg=Theme.BG_MAIN)
        self.content_frame.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        self.build_sidebar_menu()

    def build_sidebar_menu(self):
        """Constructs role-specific navigation menu items in the sidebar."""
        for widget in self.sidebar_frame.winfo_children():
            widget.destroy()
        self.nav_buttons.clear()

        tk.Label(
            self.sidebar_frame,
            text="NAVIGATION MENU",
            font=Theme.FONT_BADGE,
            bg=Theme.BG_SIDEBAR,
            fg=Theme.TEXT_DIM
        ).pack(anchor=tk.W, pady=(0, 10), padx=8)

        menu_items = self.get_menu_items_for_role()

        for key, label, icon in menu_items:
            btn = tk.Button(
                self.sidebar_frame,
                text=f"  {icon}  {label}",
                anchor="w",
                font=Theme.FONT_BODY,
                bg=Theme.BG_SIDEBAR,
                fg=Theme.TEXT_PRIMARY,
                activebackground=Theme.BG_CARD_HOVER,
                activeforeground=Theme.ACCENT_PRIMARY,
                relief=tk.FLAT,
                bd=0,
                padx=10,
                pady=8,
                cursor="hand2",
                command=lambda k=key: self.navigate_to(k)
            )
            btn.pack(fill=tk.X, pady=2)
            self.nav_buttons[key] = btn

    def get_menu_items_for_role(self) -> List[tuple]:
        """Returns the list of (key, label, icon) accessible for current user role."""
        if not self.current_session:
            return []

        role = self.current_session.role_name

        if role == "Customer":
            return [
                ("dashboard", "Dashboard Overview", "📊"),
                ("transfers", "Internal Transfers", "💸"),
                ("accounts", "Accounts & Balances", "💳"),
                ("cards", "Cards Management", "🪪"),
                ("wallets", "Digital Wallet", "👛"),
                ("beneficiaries", "Beneficiaries", "👥"),
                ("loans", "Loans & Credit", "💰"),
                ("investments", "Investments & Wealth", "📈"),
                ("bills", "Utility Bill Pay", "💡"),
                ("history", "Transaction History", "📜"),
                ("budgets", "Budgets & Analytics", "📉"),
                ("notifications", "Notifications", "🔔"),
                ("support", "Help Desk & Support", "🎧"),
                ("profile", "Profile & KYC Status", "👤")
            ]
        elif role == "Operations":
            return [
                ("dashboard", "Operations Overview", "📊"),
                ("operations_portal", "KYC & Support Queue", "⚙️"),
                ("cust_search", "Customer Account Search", "🔍"),
                ("reports_ops", "Operational Reports", "📋")
            ]
        elif role == "Compliance":
            return [
                ("dashboard", "Compliance Overview", "📊"),
                ("compliance_portal", "AML Surveillance Alerts", "🚨"),
                ("compliance_ledger", "Transaction Audit Ledger", "📜"),
                ("reports_audit", "Compliance Audit Reports", "📑")
            ]
        elif role == "Administrator":
            return [
                ("dashboard", "Admin Dashboard", "📊"),
                ("admin_portal", "User & Role Matrix", "🛡️"),
                ("admin_audit", "System Audit Logs", "📋"),
                ("sys_config", "Platform Configuration", "⚙️")
            ]
        else:
            return [("dashboard", "Dashboard Overview", "📊")]

    def navigate_to(self, view_key: str):
        """Switches the active content frame view with role permission checks."""
        # Check authorization boundary
        if not self.is_authorized_for_view(view_key):
            self.show_access_denied(view_key)
            return

        # Destroy old view
        if self.active_view_widget:
            self.active_view_widget.destroy()
            self.active_view_widget = None

        self.active_view_key = view_key
        self.update_nav_button_styles(view_key)

        # Create new view
        new_view = self.create_view_instance(view_key)
        new_view.pack(fill=tk.BOTH, expand=True)
        self.active_view_widget = new_view

    def is_authorized_for_view(self, view_key: str) -> bool:
        """Enforces role-based boundaries on navigation targets."""
        if not self.current_session:
            return False

        role = self.current_session.role_name

        # Admin views require Administrator role
        if view_key in ("admin_portal", "admin_audit", "sys_config"):
            return role == "Administrator"

        # Compliance views require Compliance role
        if view_key in ("compliance_portal", "compliance_ledger", "reports_audit"):
            return role == "Compliance"

        # Operations views require Operations role
        if view_key in ("operations_portal", "cust_search", "reports_ops"):
            return role == "Operations"

        return True

    def show_access_denied(self, view_key: str):
        """Displays an access denied barrier if a user navigates to an unauthorized view."""
        if not hasattr(self, "content_frame") or self.content_frame is None:
            return

        if self.active_view_widget:
            self.active_view_widget.destroy()
            self.active_view_widget = None

        frame = tk.Frame(self.content_frame, bg=Theme.BG_MAIN, padx=40, pady=40)
        frame.pack(fill=tk.BOTH, expand=True)

        card = tk.Frame(frame, bg=Theme.DANGER_BG, padx=30, pady=24, highlightthickness=1, highlightbackground=Theme.DANGER)
        card.pack(fill=tk.BOTH, expand=True)

        username = self.current_session.username if self.current_session else "Unauthenticated"
        role_name = self.current_session.role_name if self.current_session else "None"

        tk.Label(card, text="🛑 ACCESS DENIED: ROLE BOUNDARY ENFORCED", font=Theme.FONT_TITLE, bg=Theme.DANGER_BG, fg=Theme.DANGER).pack(anchor=tk.W, pady=(0, 6))
        tk.Label(
            card,
            text=f"User '{username}' with role '{role_name}' does not possess required privileges for view '{view_key}'.",
            font=Theme.FONT_BODY,
            bg=Theme.DANGER_BG,
            fg=Theme.TEXT_PRIMARY
        ).pack(anchor=tk.W, pady=(0, 16))

        btn = tk.Button(
            card,
            text="← Return to Authorized Dashboard",
            command=lambda: self.navigate_to("dashboard"),
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.TEXT_PRIMARY,
            relief=tk.FLAT,
            padx=14,
            pady=6,
            cursor="hand2"
        )
        btn.pack(anchor=tk.W)
        self.active_view_widget = frame

    def create_view_instance(self, view_key: str) -> tk.Widget:
        """Instantiates either an implemented functional view or a clearly designated placeholder view."""
        # 1. Dashboard
        if view_key == "dashboard":
            return DashboardView(self.content_frame, session=self.current_session, on_navigate=self.navigate_to)

        # 2. Transfers
        elif view_key == "transfers":
            return TransferView(self.content_frame, session=self.current_session, on_transfer_success=lambda: None)

        # 3. Compliance Portal & Workflows
        elif view_key in ("compliance_portal", "compliance_ledger", "reports_audit"):
            return ComplianceView(self.content_frame, session=self.current_session, initial_mode=view_key)

        # 4. Operations Portal & Workflows
        elif view_key in ("operations_portal", "cust_search", "reports_ops"):
            return OperationsView(self.content_frame, session=self.current_session, initial_mode=view_key)

        # 5. Administration Portal & Workflows
        elif view_key in ("admin_portal", "admin_audit", "sys_config"):
            return AdminView(self.content_frame, session=self.current_session, initial_mode=view_key)

        # -------------------------------------------------------------
        # Phase 15-B Customer Financial Services Views
        # -------------------------------------------------------------
        elif view_key == "profile":
            return ProfileView(self.content_frame, session=self.current_session)

        elif view_key == "accounts":
            return AccountsView(self.content_frame, session=self.current_session)

        elif view_key == "cards":
            return CardsView(self.content_frame, session=self.current_session)

        elif view_key == "wallets":
            return WalletView(self.content_frame, session=self.current_session)

        elif view_key == "beneficiaries":
            return BeneficiariesView(self.content_frame, session=self.current_session, on_navigate=self.navigate_to)

        # -------------------------------------------------------------
        # Phase 15-C Advanced Retail & Wealth Views
        # -------------------------------------------------------------
        elif view_key == "loans":
            return LoansView(self.content_frame, session=self.current_session)

        elif view_key == "investments":
            return InvestmentsView(self.content_frame, session=self.current_session)

        elif view_key == "bills":
            return BillsView(self.content_frame, session=self.current_session)

        elif view_key == "history":
            return HistoryView(self.content_frame, session=self.current_session)

        elif view_key == "budgets":
            return BudgetsView(self.content_frame, session=self.current_session)

        elif view_key == "support":
            return SupportView(self.content_frame, session=self.current_session)

        elif view_key == "notifications":
            return NotificationsView(self.content_frame, session=self.current_session)

        # -------------------------------------------------------------
        # Clearly Designated Placeholder Views for Upcoming Phases
        # -------------------------------------------------------------

        else:
            return PlaceholderView(
                self.content_frame,
                module_name=f"Module Workspace: {view_key.capitalize()}",
                subphase_id="Subphase 15.16",
                description="Advanced operational portal module planned for the final administrative expansion subphase.",
                connected_tables=["audit_logs"],
                planned_features=["Advanced administrative query interface.", "Real-time auditing and regulatory reporting."],
                on_back_callback=lambda: self.navigate_to("dashboard")
            )

    def update_nav_button_styles(self, active_key: str):
        """Highlights the active navigation button and resets others."""
        for key, btn in self.nav_buttons.items():
            if key == active_key:
                btn.config(
                    bg=Theme.BG_CARD,
                    fg=Theme.ACCENT_PRIMARY,
                    font=Theme.FONT_BODY_BOLD
                )
            else:
                btn.config(
                    bg=Theme.BG_SIDEBAR,
                    fg=Theme.TEXT_PRIMARY,
                    font=Theme.FONT_BODY
                )

    def logout(self):
        """Invalidates active session via AuthController and returns user to LoginView."""
        if self.current_session:
            try:
                self.auth.logout(self.current_session.session_id)
            except Exception as e:
                print(f"Error during logout: {e}")
            finally:
                self.current_session = None

        self.show_login_screen()

def run():
    app = ProfessionalFinTechApp()
    app.mainloop()

if __name__ == "__main__":
    run()
