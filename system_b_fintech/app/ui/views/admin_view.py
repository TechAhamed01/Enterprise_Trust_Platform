"""
Admin View Component (Phase 15-D: Operations, Compliance & Administration Workflows)
Displays system user accounts, assigned roles, permissions, session tracking,
customer suspension/reactivation, audit-log inspection, and safe configuration auditing.
"""

import logging
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
import json
from psycopg2.extras import RealDictCursor

from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.controllers.admin_controller import AdminController
from app.db.connection import DatabaseAdapter

logger = logging.getLogger(__name__)

class AdminView(BaseView):
    def __init__(self, parent, session: SessionData, **kwargs):
        self.initial_mode = kwargs.pop("initial_mode", "admin_portal")
        super().__init__(
            parent,
            title="System Administration & Governance Portal",
            subtitle="Platform governance, persona lifecycle management, audit logs & safe config",
            icon="🛡️",
            **kwargs
        )
        self.session = session
        self.db = DatabaseAdapter()
        self.controller = AdminController(db_adapter=self.db)

        self.build_ui()
        self.load_data()

        if self.initial_mode == "admin_audit":
            self.after(100, self.load_audit_logs)
        elif self.initial_mode == "sys_config":
            self.after(200, self.show_config_inspector)

    def build_ui(self):
        # 1. User Accounts Card with Suspend / Reactivate Controls
        card_users = self.create_card(padding=14)
        card_users.pack(fill=tk.BOTH, expand=True, pady=(0, 14))

        top_box = tk.Frame(card_users, bg=Theme.BG_CARD)
        top_box.pack(fill=tk.X, pady=(0, 8))
        tk.Label(top_box, text="System Personas & Roles", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.PURPLE).pack(side=tk.LEFT)

        btn_box = tk.Frame(top_box, bg=Theme.BG_CARD)
        btn_box.pack(side=tk.RIGHT)

        btn_suspend = tk.Button(
            btn_box,
            text="⛔ Suspend User",
            command=self.on_suspend_user,
            font=Theme.FONT_BADGE,
            bg=Theme.DANGER_BG,
            fg=Theme.DANGER,
            relief=tk.FLAT,
            padx=10,
            pady=3,
            cursor="hand2"
        )
        btn_suspend.pack(side=tk.LEFT, padx=(0, 6))

        btn_reactivate = tk.Button(
            btn_box,
            text="✓ Reactivate User",
            command=self.on_reactivate_user,
            font=Theme.FONT_BADGE,
            bg=Theme.SUCCESS_BG,
            fg=Theme.SUCCESS,
            relief=tk.FLAT,
            padx=10,
            pady=3,
            cursor="hand2"
        )
        btn_reactivate.pack(side=tk.LEFT, padx=(0, 8))

        btn_refresh = tk.Button(
            btn_box,
            text="🔄 Refresh",
            command=self.load_data,
            font=Theme.FONT_SMALL,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.TEXT_PRIMARY,
            relief=tk.FLAT,
            padx=8,
            pady=3,
            cursor="hand2"
        )
        btn_refresh.pack(side=tk.LEFT)

        columns = ("user_id", "username", "role", "status", "created_at")
        self.tree_users = ttk.Treeview(card_users, columns=columns, show="headings", height=5)
        self.tree_users.heading("user_id", text="User UUID")
        self.tree_users.heading("username", text="Username")
        self.tree_users.heading("role", text="Role Name")
        self.tree_users.heading("status", text="Account Status")
        self.tree_users.heading("created_at", text="Registered At")

        self.tree_users.column("user_id", width=220, anchor=tk.W)
        self.tree_users.column("username", width=120, anchor=tk.W)
        self.tree_users.column("role", width=120, anchor=tk.CENTER)
        self.tree_users.column("status", width=100, anchor=tk.CENTER)
        self.tree_users.column("created_at", width=160, anchor=tk.CENTER)
        self.tree_users.pack(fill=tk.BOTH, expand=True)

        # 2. Audit Log Inspector Card
        card_audit = self.create_card(padding=14)
        card_audit.pack(fill=tk.BOTH, expand=True, pady=(0, 14))

        audit_top = tk.Frame(card_audit, bg=Theme.BG_CARD)
        audit_top.pack(fill=tk.X, pady=(0, 8))
        tk.Label(audit_top, text="📋 Searchable Immutable Audit Logs", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.ACCENT_PRIMARY).pack(side=tk.LEFT)

        audit_ctrls = tk.Frame(audit_top, bg=Theme.BG_CARD)
        audit_ctrls.pack(side=tk.RIGHT)

        tk.Label(audit_ctrls, text="Table:", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_DIM).pack(side=tk.LEFT, padx=(0, 4))
        self.tbl_filter_var = tk.StringVar(value="ALL")
        self.cb_tbl = ttk.Combobox(
            audit_ctrls,
            textvariable=self.tbl_filter_var,
            values=["ALL", "bank_accounts", "wallets", "cards", "kyc_records", "fraud_alerts", "users", "support_tickets"],
            state="readonly",
            width=14,
            font=Theme.FONT_SMALL
        )
        self.cb_tbl.pack(side=tk.LEFT, padx=(0, 8))
        self.cb_tbl.bind("<<ComboboxSelected>>", lambda e: self.load_audit_logs())

        btn_load_audit = tk.Button(
            audit_ctrls,
            text="Query Logs",
            command=self.load_audit_logs,
            font=Theme.FONT_SMALL,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.TEXT_PRIMARY,
            relief=tk.FLAT,
            padx=8,
            pady=2,
            cursor="hand2"
        )
        btn_load_audit.pack(side=tk.LEFT)

        cols_audit = ("log_id", "timestamp", "username", "operation", "table", "record_id", "ip")
        self.tree_audit = ttk.Treeview(card_audit, columns=cols_audit, show="headings", height=4)
        self.tree_audit.heading("log_id", text="Log ID")
        self.tree_audit.heading("timestamp", text="Timestamp (UTC)")
        self.tree_audit.heading("username", text="Acting User")
        self.tree_audit.heading("operation", text="Op")
        self.tree_audit.heading("table", text="Target Table")
        self.tree_audit.heading("record_id", text="Record ID")
        self.tree_audit.heading("ip", text="Client IP")

        self.tree_audit.column("log_id", width=120, anchor=tk.W)
        self.tree_audit.column("timestamp", width=140, anchor=tk.CENTER)
        self.tree_audit.column("username", width=100, anchor=tk.W)
        self.tree_audit.column("operation", width=80, anchor=tk.CENTER)
        self.tree_audit.column("table", width=110, anchor=tk.W)
        self.tree_audit.column("record_id", width=140, anchor=tk.W)
        self.tree_audit.column("ip", width=110, anchor=tk.CENTER)
        self.tree_audit.pack(fill=tk.BOTH, expand=True)

        # 3. Active Security Controls & Configuration Inspector Card
        card_sec = self.create_card(padding=14)
        card_sec.pack(fill=tk.X)

        top_sec = tk.Frame(card_sec, bg=Theme.BG_CARD)
        top_sec.pack(fill=tk.X, pady=(0, 6))

        tk.Label(top_sec, text="Active Platform Security Controls & Config Inspector", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.INFO).pack(side=tk.LEFT)
        btn_inspect_cfg = tk.Button(
            top_sec,
            text="⚙️ Safe Config Dossier",
            command=self.show_config_inspector,
            font=Theme.FONT_BADGE,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.ACCENT_PRIMARY,
            relief=tk.FLAT,
            padx=10,
            pady=3,
            cursor="hand2"
        )
        btn_inspect_cfg.pack(side=tk.RIGHT)

        sec_box = tk.Frame(card_sec, bg=Theme.BG_CARD)
        sec_box.pack(fill=tk.X)

        controls = [
            ("PBKDF2 Password Security", "600,000 iterations (v1:pbkdf2:sha256)", Theme.SUCCESS),
            ("Audit-Log Least Privilege", "REVOKE UPDATE, DELETE, TRUNCATE on audit_logs", Theme.SUCCESS),
            ("Session Expiration", "12-Hour Inactivity Timeout Enforced", Theme.INFO),
            ("ECDSA Proof Engine", "SECP256k1 Cryptographic Signer", Theme.ACCENT_PRIMARY)
        ]
        for name, detail, col in controls:
            pill = tk.Frame(sec_box, bg=Theme.BG_CARD_ALT, padx=12, pady=6, highlightthickness=1, highlightbackground=Theme.BORDER_COLOR)
            pill.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 8))
            tk.Label(pill, text=name, font=Theme.FONT_BADGE, bg=Theme.BG_CARD_ALT, fg=col).pack(anchor=tk.W)
            tk.Label(pill, text=detail, font=Theme.FONT_SMALL, bg=Theme.BG_CARD_ALT, fg=Theme.TEXT_SECONDARY).pack(anchor=tk.W)

    def load_data(self):
        for item in self.tree_users.get_children():
            self.tree_users.delete(item)

        try:
            with self.db.get_connection() as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute("""
                        SELECT u.user_id, u.username, r.role_name, u.status, u.created_at
                        FROM users u
                        LEFT JOIN roles r ON u.role_id = r.role_id
                        ORDER BY u.created_at ASC;
                    """)
                    for r in cur.fetchall():
                        ts = r["created_at"].strftime("%Y-%m-%d %H:%M:%S") if r["created_at"] else "N/A"
                        self.tree_users.insert("", tk.END, iid=str(r["user_id"]), values=(
                            str(r["user_id"]),
                            r["username"],
                            r["role_name"] or "N/A",
                            r["status"],
                            ts
                        ))
        except Exception as e:
            messagebox.showerror("Database Error", f"Failed to load user personas: {e}")

        self.load_audit_logs()

    def load_audit_logs(self):
        for item in self.tree_audit.get_children():
            self.tree_audit.delete(item)

        tbl = self.tbl_filter_var.get()
        try:
            res = self.controller.get_audit_logs(self.session, table_filter=tbl, limit=15)
            for a in res.get("audit_logs", []):
                ts_str = a["timestamp"].strftime("%Y-%m-%d %H:%M:%S") if a.get("timestamp") else "—"
                self.tree_audit.insert("", tk.END, values=(
                    a["log_id"][:12] + "...",
                    ts_str,
                    a.get("username") or "System",
                    a.get("operation") or "OP",
                    a.get("target_table") or "—",
                    a.get("target_record_id") or "—",
                    a.get("ip_address") or "127.0.0.1"
                ))
        except Exception as e:
            logger.error("Failed to query audit logs: %s", e)

    def on_suspend_user(self):
        sel = self.tree_users.selection()
        if not sel:
            messagebox.showwarning("Selection Required", "Please select a user to suspend.")
            return

        user_id = sel[0]
        reason = simpledialog.askstring("Suspension Rationale", "Enter official reason for suspending this account:")
        if not reason or not reason.strip():
            messagebox.showwarning("Reason Required", "A formal reason is required for account suspension.")
            return

        try:
            res = self.controller.suspend_user(self.session, user_id=user_id, reason=reason)
            messagebox.showinfo("User Suspended", f"User {res['username']} suspended.\nFrozen Accounts: {res['frozen_accounts_count']}\nTerminated Sessions: {res['terminated_sessions_count']}")
            self.load_data()
        except Exception as e:
            messagebox.showerror("Suspension Error", str(e))

    def on_reactivate_user(self):
        sel = self.tree_users.selection()
        if not sel:
            messagebox.showwarning("Selection Required", "Please select a user to reactivate.")
            return

        user_id = sel[0]
        reason = simpledialog.askstring("Reactivation Rationale", "Enter official reason for reactivating this account:")
        if not reason or not reason.strip():
            messagebox.showwarning("Reason Required", "A formal reason is required for account reactivation.")
            return

        try:
            res = self.controller.reactivate_user(self.session, user_id=user_id, reason=reason)
            messagebox.showinfo("User Reactivated", f"User {res['username']} reactivated.\nReactivated Accounts: {res['reactivated_accounts_count']}")
            self.load_data()
        except Exception as e:
            messagebox.showerror("Reactivation Error", str(e))

    def show_config_inspector(self):
        try:
            cfg = self.controller.get_system_configuration(self.session)
            formatted = json.dumps(cfg, indent=2)

            win = tk.Toplevel(self)
            win.title("Safe System Configuration Inspector")
            win.geometry("640x520")
            win.configure(bg=Theme.BG_MAIN)

            card = tk.Frame(win, bg=Theme.BG_CARD, padx=16, pady=16)
            card.pack(fill=tk.BOTH, expand=True, padx=16, pady=16)

            tk.Label(card, text="⚙️ Approved Platform Operational Settings", font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=Theme.ACCENT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
            tk.Label(card, text="All passwords, hashes, private keys, and connection secrets are strictly redacted.", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS).pack(anchor=tk.W, pady=(0, 12))

            txt = tk.Text(card, font=Theme.FONT_MONO, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, relief=tk.FLAT, padx=10, pady=10)
            txt.pack(fill=tk.BOTH, expand=True)
            txt.insert(tk.END, formatted)
            txt.config(state=tk.DISABLED)

        except Exception as e:
            messagebox.showerror("Config Error", str(e))
