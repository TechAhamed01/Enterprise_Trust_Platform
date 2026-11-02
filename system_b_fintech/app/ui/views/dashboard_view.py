"""
Dashboard View Component
Displays role-specific overview, live financial metric pills, and quick action cards.
"""

import tkinter as tk
from tkinter import ttk
from typing import Callable, Optional
from decimal import Decimal
from psycopg2.extras import RealDictCursor

from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.db.connection import DatabaseAdapter

class DashboardView(BaseView):
    def __init__(self, parent, session: SessionData, on_navigate: Callable[[str], None], **kwargs):
        super().__init__(
            parent,
            title="Overview & Financial Dashboard",
            subtitle=f"Authenticated as {session.username} ({session.role_name})",
            icon="📊",
            **kwargs
        )
        self.session = session
        self.on_navigate = on_navigate
        self.db = DatabaseAdapter()
        self.balance_labels = {}
        self._poll_timer = None

        # Right-aligned header Refresh Button exactly in the view header bar
        self.btn_refresh = tk.Button(
            self.header_actions,
            text="🔄 Refresh",
            command=self.manual_refresh,
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.BG_CARD,
            fg=Theme.ACCENT_PRIMARY,
            activebackground=Theme.BG_CARD_HOVER,
            activeforeground=Theme.ACCENT_HOVER,
            relief=tk.FLAT,
            highlightthickness=1,
            highlightbackground=Theme.BORDER_COLOR,
            padx=14,
            pady=4,
            cursor="hand2"
        )
        self.btn_refresh.pack(side=tk.RIGHT, pady=(2, 0))

        self.build_dashboard()
        if self.session.role_name == "Customer":
            self._start_balance_polling()

    def manual_refresh(self):
        """Immediately re-queries PostgreSQL database and updates all on-screen balances."""
        self.btn_refresh.config(text="⏳ Refreshing...", state=tk.DISABLED)
        self._refresh_balances_now()
        self.after(300, lambda: self.btn_refresh.config(text="🔄 Refresh", state=tk.NORMAL))

    def destroy(self):
        if hasattr(self, "_poll_timer") and self._poll_timer:
            try:
                self.after_cancel(self._poll_timer)
            except Exception:
                pass
        super().destroy()

    def _start_balance_polling(self):
        self._poll_timer = self.after(2000, self._poll_balances)

    def _poll_balances(self):
        self._refresh_balances_now()
        self._poll_timer = self.after(2000, self._poll_balances)

    def _refresh_balances_now(self):
        try:
            with self.db.get_connection() as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute(
                        "SELECT account_id, balance FROM bank_accounts WHERE user_id = %s ORDER BY account_id;",
                        (self.session.user_id,)
                    )
                    for acc in cur.fetchall():
                        acc_id = acc["account_id"]
                        if acc_id in self.balance_labels:
                            bal = float(acc["balance"])
                            self.balance_labels[acc_id].config(
                                text=f"${bal:,.2f}",
                                fg=Theme.SUCCESS if bal > 0 else Theme.TEXT_SECONDARY
                            )

                    cur.execute("SELECT balance FROM wallets WHERE user_id = %s;", (self.session.user_id,))
                    w = cur.fetchone()
                    if w and "wallet" in self.balance_labels:
                        w_bal = float(w["balance"])
                        self.balance_labels["wallet"].config(text=f"${w_bal:,.2f}")
        except Exception:
            pass

    def create_tracked_pill(self, parent: tk.Widget, label: str, value: str, color: str = Theme.ACCENT_PRIMARY, subtext: str = ""):
        card = tk.Frame(parent, bg=Theme.BG_CARD, padx=16, pady=14, highlightthickness=1, highlightbackground=Theme.BORDER_COLOR)
        lbl_title = tk.Label(card, text=label.upper(), font=Theme.FONT_BADGE, bg=Theme.BG_CARD, fg=Theme.TEXT_SECONDARY)
        lbl_title.pack(anchor=tk.W)
        lbl_val = tk.Label(card, text=value, font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=color)
        lbl_val.pack(anchor=tk.W, pady=(4, 2))
        if subtext:
            lbl_sub = tk.Label(card, text=subtext, font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_DIM)
            lbl_sub.pack(anchor=tk.W)
        return card, lbl_val

    def build_dashboard(self):
        if self.session.role_name == "Customer":
            self.build_customer_dashboard()
        elif self.session.role_name == "Operations":
            self.build_operations_dashboard()
        elif self.session.role_name == "Compliance":
            self.build_compliance_dashboard()
        elif self.session.role_name == "Administrator":
            self.build_admin_dashboard()
        else:
            self.build_generic_dashboard()

    def build_customer_dashboard(self):
        # Fetch customer accounts and balances
        accounts = []
        wallet_balance = 0.0
        full_name = self.session.username.capitalize()

        try:
            with self.db.get_connection() as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    # User profile
                    cur.execute("SELECT full_name FROM user_profiles WHERE user_id = %s;", (self.session.user_id,))
                    p = cur.fetchone()
                    if p and p["full_name"]:
                        full_name = p["full_name"]

                    # Bank accounts
                    cur.execute("""
                        SELECT account_id, account_type, bank_name, balance, status
                        FROM bank_accounts
                        WHERE user_id = %s
                        ORDER BY account_id;
                    """, (self.session.user_id,))
                    accounts = cur.fetchall()

                    # Wallet
                    cur.execute("SELECT balance FROM wallets WHERE user_id = %s;", (self.session.user_id,))
                    w = cur.fetchone()
                    if w:
                        wallet_balance = float(w["balance"])
        except Exception as e:
            pass

        # Greeting banner
        greet_card = self.create_card()
        greet_card.pack(fill=tk.X, pady=(0, 16))

        lbl_greet = tk.Label(
            greet_card,
            text=f"Welcome back, {full_name}!",
            font=Theme.FONT_TITLE,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_PRIMARY
        )
        lbl_greet.pack(anchor=tk.W)

        lbl_role = tk.Label(
            greet_card,
            text=f"Retail Banking Account • Client ID: {self.session.user_id[:13]}... • Verified Profile",
            font=Theme.FONT_SMALL,
            bg=Theme.BG_CARD,
            fg=Theme.SUCCESS
        )
        lbl_role.pack(anchor=tk.W, pady=(2, 0))

        # Financial Metrics Row
        pills_row = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        pills_row.pack(fill=tk.X, pady=(0, 20))

        if accounts:
            for acc in accounts:
                bal = float(acc["balance"])
                acc_id = acc["account_id"]
                pill, lbl_val = self.create_tracked_pill(
                    pills_row,
                    f"{acc['account_type']} ({acc_id})",
                    f"${bal:,.2f}",
                    Theme.SUCCESS if bal > 0 else Theme.TEXT_SECONDARY,
                    f"{acc['bank_name']} • {acc['status']}"
                )
                self.balance_labels[acc_id] = lbl_val
                pill.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 12))
        else:
            pill = self.create_stat_pill(pills_row, "Primary Account", "$0.00", Theme.TEXT_SECONDARY, "No accounts found")
            pill.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 12))

        # Wallet Pill
        w_pill, w_lbl = self.create_tracked_pill(
            pills_row,
            "Digital Wallet",
            f"${wallet_balance:,.2f}",
            Theme.INFO,
            "Instant Transfer Reserve"
        )
        self.balance_labels["wallet"] = w_lbl
        w_pill.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        # Quick Actions Section
        lbl_act = tk.Label(
            self.content_container,
            text="FREQUENT WORKSPACES",
            font=Theme.FONT_BADGE,
            bg=Theme.BG_MAIN,
            fg=Theme.TEXT_SECONDARY
        )
        lbl_act.pack(anchor=tk.W, pady=(4, 8))

        actions_frame = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        actions_frame.pack(fill=tk.X)

        self.create_action_card(
            actions_frame,
            "💸 Execute Internal Transfer",
            "Send money between TrustBank verified accounts with live cryptographic trust anchoring.",
            lambda: self.on_navigate("transfers")
        ).pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 12))

        self.create_action_card(
            actions_frame,
            "📜 Transaction History",
            "Audit complete ledger history, reference numbers, and transaction status receipts.",
            lambda: self.on_navigate("history")
        ).pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 12))

        self.create_action_card(
            actions_frame,
            "🪪 Cards Management",
            "Manage masked debit/credit cards, limits, and view card network statuses.",
            lambda: self.on_navigate("cards")
        ).pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

    def build_operations_dashboard(self):
        # Operational Metrics
        pills_row = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        pills_row.pack(fill=tk.X, pady=(0, 20))

        kyc_pending = 0
        open_tickets = 0
        try:
            with self.db.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT count(*) FROM kyc_records WHERE status = 'PENDING';")
                    kyc_pending = cur.fetchone()[0]
                    cur.execute("SELECT count(*) FROM support_tickets WHERE status = 'OPEN';")
                    open_tickets = cur.fetchone()[0]
        except Exception:
            pass

        self.create_stat_pill(pills_row, "Pending KYC Documents", str(kyc_pending), Theme.WARNING, "Requires review & approval").pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 12))
        self.create_stat_pill(pills_row, "Open Support Tickets", str(open_tickets), Theme.INFO, "Awaiting staff response").pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 12))
        self.create_stat_pill(pills_row, "Operational Status", "NORMAL", Theme.SUCCESS, "System B services online").pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        card = self.create_card()
        card.pack(fill=tk.BOTH, expand=True, pady=10)
        tk.Label(card, text="Operations Management Console", font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 8))
        tk.Label(card, text="Access the KYC verification queue, inspect customer profiles, and manage help desk requests.", font=Theme.FONT_BODY, bg=Theme.BG_CARD, fg=Theme.TEXT_SECONDARY).pack(anchor=tk.W, pady=(0, 16))
        
        btn = tk.Button(card, text="Open Operations Portal →", command=lambda: self.on_navigate("operations_portal"), font=Theme.FONT_BODY_BOLD, bg=Theme.WARNING, fg=Theme.TEXT_INVERSE, relief=tk.FLAT, padx=14, pady=8, cursor="hand2")
        btn.pack(anchor=tk.W)

    def build_compliance_dashboard(self):
        pills_row = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        pills_row.pack(fill=tk.X, pady=(0, 20))

        alert_count = 0
        try:
            with self.db.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT count(*) FROM fraud_alerts;")
                    alert_count = cur.fetchone()[0]
        except Exception:
            pass

        self.create_stat_pill(pills_row, "Flagged AML Alerts", str(alert_count), Theme.DANGER, "High severity triage required").pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 12))
        self.create_stat_pill(pills_row, "Audited Transactions", "12", Theme.INFO, "Cryptographically anchored").pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 12))
        self.create_stat_pill(pills_row, "Surveillance Engine", "ACTIVE", Theme.SUCCESS, "Threshold rules operational").pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        card = self.create_card()
        card.pack(fill=tk.BOTH, expand=True, pady=10)
        tk.Label(card, text="Compliance & AML Monitoring Center", font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 8))
        tk.Label(card, text="Inspect flagged suspicious accounts (including prototype persona david_flagged), audit ledger history, and triage velocity violations.", font=Theme.FONT_BODY, bg=Theme.BG_CARD, fg=Theme.TEXT_SECONDARY).pack(anchor=tk.W, pady=(0, 16))
        
        btn = tk.Button(card, text="Open AML Alert Console →", command=lambda: self.on_navigate("compliance_portal"), font=Theme.FONT_BODY_BOLD, bg=Theme.DANGER, fg=Theme.TEXT_INVERSE, relief=tk.FLAT, padx=14, pady=8, cursor="hand2")
        btn.pack(anchor=tk.W)

    def build_admin_dashboard(self):
        pills_row = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        pills_row.pack(fill=tk.X, pady=(0, 20))

        user_count = 0
        role_count = 0
        try:
            with self.db.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT count(*) FROM users;")
                    user_count = cur.fetchone()[0]
                    cur.execute("SELECT count(*) FROM roles;")
                    role_count = cur.fetchone()[0]
        except Exception:
            pass

        self.create_stat_pill(pills_row, "Active Personas", str(user_count), Theme.PURPLE, "Synthetic seed personas").pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 12))
        self.create_stat_pill(pills_row, "RBAC Roles", str(role_count), Theme.INFO, "Granular JSONB permissions").pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 12))
        self.create_stat_pill(pills_row, "Platform Security", "HARDENED", Theme.SUCCESS, "PBKDF2 600K iterations").pack(side=tk.LEFT, fill=tk.BOTH, expand=True)

        card = self.create_card()
        card.pack(fill=tk.BOTH, expand=True, pady=10)
        tk.Label(card, text="System Administration & Audit Matrix", font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 8))
        tk.Label(card, text="Manage application roles, view session lifecycles, and inspect database audit log events.", font=Theme.FONT_BODY, bg=Theme.BG_CARD, fg=Theme.TEXT_SECONDARY).pack(anchor=tk.W, pady=(0, 16))
        
        btn = tk.Button(card, text="Open Administration Console →", command=lambda: self.on_navigate("admin_portal"), font=Theme.FONT_BODY_BOLD, bg=Theme.PURPLE, fg=Theme.TEXT_INVERSE, relief=tk.FLAT, padx=14, pady=8, cursor="hand2")
        btn.pack(anchor=tk.W)

    def build_generic_dashboard(self):
        card = self.create_card()
        card.pack(fill=tk.BOTH, expand=True)
        tk.Label(card, text=f"Welcome, {self.session.username}", font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W)

    def create_action_card(self, parent: tk.Widget, title: str, description: str, action: Callable[[], None]) -> tk.Frame:
        card = tk.Frame(parent, bg=Theme.BG_CARD, padx=16, pady=16, highlightthickness=1, highlightbackground=Theme.BORDER_COLOR, cursor="hand2")
        lbl_t = tk.Label(card, text=title, font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.ACCENT_PRIMARY)
        lbl_t.pack(anchor=tk.W)
        lbl_d = tk.Label(card, text=description, font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_SECONDARY, wraplength=200, justify=tk.LEFT)
        lbl_d.pack(anchor=tk.W, pady=(4, 12))
        btn = tk.Button(card, text="Open →", command=action, font=Theme.FONT_SMALL, bg=Theme.BG_CARD_ALT, fg=Theme.TEXT_PRIMARY, relief=tk.FLAT, padx=10, pady=4, cursor="hand2")
        btn.pack(anchor=tk.W)
        card.bind("<Button-1>", lambda e: action())
        lbl_t.bind("<Button-1>", lambda e: action())
        lbl_d.bind("<Button-1>", lambda e: action())
        return card
