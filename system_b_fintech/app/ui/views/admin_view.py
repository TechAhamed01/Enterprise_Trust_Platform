"""
Admin View Component
Displays system user accounts, assigned roles, permissions, and session tracking.
"""

import tkinter as tk
from tkinter import ttk, messagebox
from psycopg2.extras import RealDictCursor

from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.db.connection import DatabaseAdapter

class AdminView(BaseView):
    def __init__(self, parent, session: SessionData, **kwargs):
        super().__init__(
            parent,
            title="System Administration & Role Matrix",
            subtitle="Platform governance, persona lifecycle management & active audit logs",
            icon="🛡️",
            **kwargs
        )
        self.session = session
        self.db = DatabaseAdapter()
        self.build_ui()
        self.load_data()

    def build_ui(self):
        # Two-tab or stacked cards
        card_users = self.create_card()
        card_users.pack(fill=tk.BOTH, expand=True, pady=(0, 16))

        top_box = tk.Frame(card_users, bg=Theme.BG_CARD)
        top_box.pack(fill=tk.X, pady=(0, 8))
        tk.Label(top_box, text="System Personas & Roles", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.PURPLE).pack(side=tk.LEFT)
        btn_refresh = tk.Button(top_box, text="🔄 Refresh", command=self.load_data, font=Theme.FONT_SMALL, bg=Theme.BG_CARD_ALT, fg=Theme.TEXT_PRIMARY, relief=tk.FLAT, padx=10, pady=3, cursor="hand2")
        btn_refresh.pack(side=tk.RIGHT)

        columns = ("user_id", "username", "role", "status", "created_at")
        self.tree_users = ttk.Treeview(card_users, columns=columns, show="headings", height=7)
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

        # Active Security Controls Summary
        card_sec = self.create_card(padding=14)
        card_sec.pack(fill=tk.X)
        tk.Label(card_sec, text="Active Platform Security Controls", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.INFO).pack(anchor=tk.W, pady=(0, 6))
        
        sec_box = tk.Frame(card_sec, bg=Theme.BG_CARD)
        sec_box.pack(fill=tk.X)

        controls = [
            ("PBKDF2 Password Security", "600,000 iterations (v1:pbkdf2:sha256)", Theme.SUCCESS),
            ("Audit-Log Least Privilege", "REVOKE UPDATE, DELETE, TRUNCATE on audit_logs", Theme.SUCCESS),
            ("Session Expiration", "8-Hour Inactivity Timeout Enforced", Theme.INFO),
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
                        self.tree_users.insert("", tk.END, values=(
                            str(r["user_id"]),
                            r["username"],
                            r["role_name"] or "N/A",
                            r["status"],
                            ts
                        ))
        except Exception as e:
            messagebox.showerror("Database Error", f"Failed to load user personas: {e}")
