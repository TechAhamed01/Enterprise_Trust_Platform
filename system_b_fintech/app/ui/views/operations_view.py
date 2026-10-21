"""
Operations View Component
Displays KYC verification queue, customer document status, and support tickets.
"""

import logging
import tkinter as tk
from tkinter import ttk, messagebox
from psycopg2.extras import RealDictCursor

from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.db.connection import DatabaseAdapter

logger = logging.getLogger(__name__)

class OperationsView(BaseView):
    def __init__(self, parent, session: SessionData, **kwargs):
        super().__init__(
            parent,
            title="Operations & Customer Support Portal",
            subtitle="KYC verification workflows, customer accounts & help desk ticketing",
            icon="⚙️",
            **kwargs
        )
        self.session = session
        self.db = DatabaseAdapter()
        self.build_ui()
        self.load_data()

    def build_ui(self):
        # Two-section layout: KYC Queue on top, Support Tickets below
        card_kyc = self.create_card()
        card_kyc.pack(fill=tk.BOTH, expand=True, pady=(0, 16))

        top_kyc = tk.Frame(card_kyc, bg=Theme.BG_CARD)
        top_kyc.pack(fill=tk.X, pady=(0, 8))
        tk.Label(top_kyc, text="Customer KYC Verification Queue", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.WARNING).pack(side=tk.LEFT)
        btn_refresh = tk.Button(top_kyc, text="🔄 Refresh", command=self.load_data, font=Theme.FONT_SMALL, bg=Theme.BG_CARD_ALT, fg=Theme.TEXT_PRIMARY, relief=tk.FLAT, padx=10, pady=3, cursor="hand2")
        btn_refresh.pack(side=tk.RIGHT)

        cols_kyc = ("kyc_id", "username", "full_name", "doc_type", "doc_num", "status", "submitted_at")
        self.tree_kyc = ttk.Treeview(card_kyc, columns=cols_kyc, show="headings", height=4)
        self.tree_kyc.heading("kyc_id", text="KYC Record ID")
        self.tree_kyc.heading("username", text="Username")
        self.tree_kyc.heading("full_name", text="Customer Name")
        self.tree_kyc.heading("doc_type", text="Document Type")
        self.tree_kyc.heading("doc_num", text="Document Number")
        self.tree_kyc.heading("status", text="KYC Status")
        self.tree_kyc.heading("submitted_at", text="Submitted At")

        self.tree_kyc.column("kyc_id", width=140, anchor=tk.W)
        self.tree_kyc.column("username", width=100, anchor=tk.W)
        self.tree_kyc.column("full_name", width=140, anchor=tk.W)
        self.tree_kyc.column("doc_type", width=120, anchor=tk.CENTER)
        self.tree_kyc.column("doc_num", width=120, anchor=tk.CENTER)
        self.tree_kyc.column("status", width=90, anchor=tk.CENTER)
        self.tree_kyc.column("submitted_at", width=140, anchor=tk.CENTER)
        self.tree_kyc.pack(fill=tk.BOTH, expand=True)

        # Support Tickets Card
        card_tickets = self.create_card()
        card_tickets.pack(fill=tk.BOTH, expand=True)

        tk.Label(card_tickets, text="Active Help Desk Tickets", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.INFO).pack(anchor=tk.W, pady=(0, 8))

        cols_t = ("ticket_id", "username", "subject", "category", "priority", "status", "created_at")
        self.tree_tickets = ttk.Treeview(card_tickets, columns=cols_t, show="headings", height=4)
        self.tree_tickets.heading("ticket_id", text="Ticket ID")
        self.tree_tickets.heading("username", text="Customer")
        self.tree_tickets.heading("subject", text="Subject")
        self.tree_tickets.heading("category", text="Category")
        self.tree_tickets.heading("priority", text="Priority")
        self.tree_tickets.heading("status", text="Status")
        self.tree_tickets.heading("created_at", text="Created At")

        self.tree_tickets.column("ticket_id", width=110, anchor=tk.W)
        self.tree_tickets.column("username", width=100, anchor=tk.W)
        self.tree_tickets.column("subject", width=180, anchor=tk.W)
        self.tree_tickets.column("category", width=90, anchor=tk.CENTER)
        self.tree_tickets.column("priority", width=80, anchor=tk.CENTER)
        self.tree_tickets.column("status", width=80, anchor=tk.CENTER)
        self.tree_tickets.column("created_at", width=140, anchor=tk.CENTER)
        self.tree_tickets.pack(fill=tk.BOTH, expand=True)

    def load_data(self):
        for item in self.tree_kyc.get_children():
            self.tree_kyc.delete(item)
        for item in self.tree_tickets.get_children():
            self.tree_tickets.delete(item)

        try:
            with self.db.get_connection() as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    # KYC records query: Selects submission timestamp with fallback, handling nullable values
                    cur.execute("""
                        SELECT k.kyc_id, u.username, p.full_name, k.document_type, k.document_number, k.status,
                               COALESCE(k.created_at, k.verified_at, u.created_at) AS submitted_at
                        FROM kyc_records k
                        JOIN users u ON k.user_id = u.user_id
                        LEFT JOIN user_profiles p ON u.user_id = p.user_id
                        ORDER BY COALESCE(k.created_at, k.verified_at, u.created_at) DESC;
                    """)
                    for r in cur.fetchall():
                        raw_ts = r.get("submitted_at")
                        ts = raw_ts.strftime("%Y-%m-%d %H:%M") if raw_ts else "N/A"
                        self.tree_kyc.insert("", tk.END, values=(
                            str(r["kyc_id"])[:12] + "...",
                            r["username"],
                            r.get("full_name") or "N/A",
                            r.get("document_type") or "N/A",
                            r.get("document_number") or "N/A",
                            r.get("status") or "PENDING",
                            ts
                        ))

                    # Support tickets query
                    cur.execute("""
                        SELECT t.ticket_id, u.username, t.subject, t.category, t.priority, t.status, t.created_at
                        FROM support_tickets t
                        JOIN users u ON t.user_id = u.user_id
                        ORDER BY t.created_at DESC;
                    """)
                    for r in cur.fetchall():
                        raw_ts = r.get("created_at")
                        ts = raw_ts.strftime("%Y-%m-%d %H:%M") if raw_ts else "N/A"
                        self.tree_tickets.insert("", tk.END, values=(
                            r["ticket_id"],
                            r["username"],
                            r.get("subject") or "N/A",
                            r.get("category") or "N/A",
                            r.get("priority") or "MEDIUM",
                            r.get("status") or "OPEN",
                            ts
                        ))
        except Exception as e:
            logger.error("Failed to load operations records: %s", e, exc_info=True)
            messagebox.showerror(
                "Operations Portal Error",
                "Unable to load operations records from database. Please verify database connectivity or contact system administration."
            )
