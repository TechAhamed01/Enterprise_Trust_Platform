"""
Operations View Component (Phase 15-D: Operations, Compliance & Administration Workflows)
Provides operational review workflows:
- KYC verification queue review with authorized approve/reject actions.
- Help desk support ticket management with status transitions and resolution notes.
- Customer directory search and customer account dossiers.
"""

import logging
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
from datetime import datetime
from psycopg2.extras import RealDictCursor

from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.controllers.operations_controller import OperationsController
from app.db.connection import DatabaseAdapter

logger = logging.getLogger(__name__)

class OperationsView(BaseView):
    def __init__(self, parent, session: SessionData, **kwargs):
        self.initial_mode = kwargs.pop("initial_mode", "operations_portal")
        super().__init__(
            parent,
            title="Operations & Customer Support Portal",
            subtitle="KYC verification workflows, customer accounts & help desk ticketing",
            icon="⚙️",
            **kwargs
        )
        self.session = session
        self.db = DatabaseAdapter()
        self.controller = OperationsController(db_adapter=self.db)
        self.kyc_map = {}
        self.ticket_map = {}

        self.build_ui()
        self.load_data()

        if self.initial_mode == "cust_search":
            self.after(100, lambda: self.ent_search.focus_set())
        elif self.initial_mode == "reports_ops":
            self.after(200, self.show_operations_report_dialog)

    def build_ui(self):
        # 1. KYC Verification Queue Card
        card_kyc = self.create_card(padding=14)
        card_kyc.pack(fill=tk.BOTH, expand=True, pady=(0, 14))

        top_kyc = tk.Frame(card_kyc, bg=Theme.BG_CARD)
        top_kyc.pack(fill=tk.X, pady=(0, 8))
        tk.Label(top_kyc, text="Customer KYC Verification Queue", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.WARNING).pack(side=tk.LEFT)

        btn_box_kyc = tk.Frame(top_kyc, bg=Theme.BG_CARD)
        btn_box_kyc.pack(side=tk.RIGHT)

        btn_approve = tk.Button(
            btn_box_kyc,
            text="✓ Approve KYC",
            command=lambda: self.on_review_kyc("APPROVE"),
            font=Theme.FONT_BADGE,
            bg=Theme.SUCCESS,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=10,
            pady=3,
            cursor="hand2"
        )
        btn_approve.pack(side=tk.LEFT, padx=(0, 6))

        btn_reject = tk.Button(
            btn_box_kyc,
            text="✗ Reject KYC",
            command=lambda: self.on_review_kyc("REJECT"),
            font=Theme.FONT_BADGE,
            bg=Theme.DANGER_BG,
            fg=Theme.DANGER,
            relief=tk.FLAT,
            padx=10,
            pady=3,
            cursor="hand2"
        )
        btn_reject.pack(side=tk.LEFT, padx=(0, 8))

        btn_refresh = tk.Button(
            btn_box_kyc,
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

        # 2. Support Tickets Card
        card_tickets = self.create_card(padding=14)
        card_tickets.pack(fill=tk.BOTH, expand=True, pady=(0, 14))

        top_tickets = tk.Frame(card_tickets, bg=Theme.BG_CARD)
        top_tickets.pack(fill=tk.X, pady=(0, 8))
        tk.Label(top_tickets, text="Active Help Desk Tickets", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.INFO).pack(side=tk.LEFT)

        btn_box_t = tk.Frame(top_tickets, bg=Theme.BG_CARD)
        btn_box_t.pack(side=tk.RIGHT)

        btn_inprogress = tk.Button(
            btn_box_t,
            text="⚡ In Progress",
            command=lambda: self.on_update_ticket("IN_PROGRESS"),
            font=Theme.FONT_BADGE,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.ACCENT_PRIMARY,
            relief=tk.FLAT,
            padx=8,
            pady=3,
            cursor="hand2"
        )
        btn_inprogress.pack(side=tk.LEFT, padx=(0, 6))

        btn_resolve = tk.Button(
            btn_box_t,
            text="✓ Resolve",
            command=lambda: self.on_update_ticket("RESOLVED"),
            font=Theme.FONT_BADGE,
            bg=Theme.SUCCESS,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=8,
            pady=3,
            cursor="hand2"
        )
        btn_resolve.pack(side=tk.LEFT, padx=(0, 6))

        btn_close = tk.Button(
            btn_box_t,
            text="✖ Close",
            command=lambda: self.on_update_ticket("CLOSED"),
            font=Theme.FONT_BADGE,
            bg=Theme.DANGER_BG,
            fg=Theme.DANGER,
            relief=tk.FLAT,
            padx=8,
            pady=3,
            cursor="hand2"
        )
        btn_close.pack(side=tk.LEFT)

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

        # 3. Customer Search & Reporting Card
        card_search = self.create_card(padding=14)
        card_search.pack(fill=tk.X)

        search_bar = tk.Frame(card_search, bg=Theme.BG_CARD)
        search_bar.pack(fill=tk.X, pady=(0, 8))

        tk.Label(search_bar, text="🔍 Customer Directory Search:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT, padx=(0, 8))
        self.ent_search = tk.Entry(search_bar, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, width=24, relief=tk.FLAT)
        self.ent_search.pack(side=tk.LEFT, padx=(0, 10), ipady=3)
        self.ent_search.bind("<Return>", lambda e: self.search_customers())

        btn_do_search = tk.Button(
            search_bar,
            text="Search",
            command=self.search_customers,
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.ACCENT_PRIMARY,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=12,
            pady=3,
            cursor="hand2"
        )
        btn_do_search.pack(side=tk.LEFT, padx=(0, 8))

        btn_dossier = tk.Button(
            search_bar,
            text="📄 Customer Dossier",
            command=self.show_customer_dossier,
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.ACCENT_PRIMARY,
            relief=tk.FLAT,
            padx=10,
            pady=3,
            cursor="hand2"
        )
        btn_dossier.pack(side=tk.LEFT, padx=(0, 10))

        self.lbl_search_info = tk.Label(search_bar, text="", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_SECONDARY)
        self.lbl_search_info.pack(side=tk.LEFT)

        cols_s = ("username", "full_name", "email", "phone", "status", "kyc", "accounts", "balance")
        self.tree_search = ttk.Treeview(card_search, columns=cols_s, show="headings", height=3)
        self.tree_search.heading("username", text="Username")
        self.tree_search.heading("full_name", text="Full Name")
        self.tree_search.heading("email", text="Email")
        self.tree_search.heading("phone", text="Phone")
        self.tree_search.heading("status", text="Account")
        self.tree_search.heading("kyc", text="KYC")
        self.tree_search.heading("accounts", text="Accounts")
        self.tree_search.heading("balance", text="Aggregate Balance ($)")

        self.tree_search.column("username", width=100, anchor=tk.W)
        self.tree_search.column("full_name", width=130, anchor=tk.W)
        self.tree_search.column("email", width=150, anchor=tk.W)
        self.tree_search.column("phone", width=110, anchor=tk.CENTER)
        self.tree_search.column("status", width=80, anchor=tk.CENTER)
        self.tree_search.column("kyc", width=80, anchor=tk.CENTER)
        self.tree_search.column("accounts", width=70, anchor=tk.CENTER)
        self.tree_search.column("balance", width=120, anchor=tk.E)
        self.tree_search.pack(fill=tk.BOTH, expand=True)

    def load_data(self):
        for item in self.tree_kyc.get_children():
            self.tree_kyc.delete(item)
        for item in self.tree_tickets.get_children():
            self.tree_tickets.delete(item)

        self.kyc_map.clear()
        self.ticket_map.clear()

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
                        kid = str(r["kyc_id"])
                        self.kyc_map[kid] = r
                        self.tree_kyc.insert("", tk.END, iid=kid, values=(
                            kid[:12] + "...",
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
                        tid = r["ticket_id"]
                        self.ticket_map[tid] = r
                        self.tree_tickets.insert("", tk.END, iid=tid, values=(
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

    def on_review_kyc(self, action: str):
        sel = self.tree_kyc.selection()
        if not sel:
            messagebox.showwarning("Selection Required", "Please select a KYC submission row to review.")
            return

        kyc_id = sel[0]
        notes = simpledialog.askstring("Review Notes", f"Enter review notes for {action}:") or ""
        try:
            res = self.controller.review_kyc(self.session, kyc_id=kyc_id, action=action, notes=notes)
            messagebox.showinfo("KYC Review Complete", f"KYC Record has been set to: {res['status']}")
            self.load_data()
        except Exception as e:
            messagebox.showerror("KYC Review Error", str(e))

    def on_update_ticket(self, new_status: str):
        sel = self.tree_tickets.selection()
        if not sel:
            messagebox.showwarning("Selection Required", "Please select a support ticket from the table.")
            return

        ticket_id = sel[0]
        notes = simpledialog.askstring("Resolution Notes", f"Enter staff notes for setting status to {new_status}:") or ""
        try:
            self.controller.update_ticket_status(self.session, ticket_id=ticket_id, new_status=new_status, resolution_notes=notes)
            messagebox.showinfo("Ticket Updated", f"Ticket {ticket_id} status updated to {new_status}.")
            self.load_data()
        except Exception as e:
            messagebox.showerror("Ticket Update Error", str(e))

    def search_customers(self):
        q = self.ent_search.get().strip()
        if not q:
            return

        for row in self.tree_search.get_children():
            self.tree_search.delete(row)

        try:
            results = self.controller.search_customers(self.session, query=q)
            self.lbl_search_info.config(text=f"Found {len(results)} match(es)")
            for r in results:
                self.tree_search.insert("", tk.END, values=(
                    r["username"],
                    r.get("full_name") or "—",
                    r.get("email") or "—",
                    r.get("phone_number") or "—",
                    r.get("account_status") or "ACTIVE",
                    r.get("kyc_status") or "UNVERIFIED",
                    r.get("total_bank_accounts", 0),
                    f"${r.get('aggregate_balance', 0):,.2f}"
                ))
        except Exception as e:
            self.lbl_search_info.config(text=f"Search failed: {e}")

    def show_customer_dossier(self):
        sel = self.tree_search.selection()
        username = None
        if sel:
            username = self.tree_search.item(sel[0])["values"][0]
        else:
            username = simpledialog.askstring("Customer Dossier", "Enter Customer Username to inspect dossier:")
        if not username or not str(username).strip():
            return
        try:
            with self.db.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT user_id FROM users WHERE username = %s;", (str(username).strip(),))
                    row = cur.fetchone()
                    if not row:
                        messagebox.showwarning("Not Found", f"No customer found with username '{username}'.")
                        return
                    target_uid = str(row[0])

            dossier = self.controller.get_customer_account_report(self.session, user_id=target_uid)
            cust = dossier["customer"]
            accs = dossier["accounts"]
            cards = dossier["cards"]

            modal = tk.Toplevel(self)
            modal.title(f"Operational Dossier — {cust['username']}")
            modal.geometry("560x480")
            modal.configure(bg=Theme.BG_MAIN)
            modal.transient(self)
            modal.grab_set()

            frame = tk.Frame(modal, bg=Theme.BG_MAIN, padx=20, pady=20)
            frame.pack(fill=tk.BOTH, expand=True)

            tk.Label(frame, text=f"Customer Account Dossier: {cust['username']}", font=Theme.FONT_TITLE, bg=Theme.BG_MAIN, fg=Theme.ACCENT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
            tk.Label(frame, text=f"Name: {cust.get('full_name') or 'N/A'} | Email: {cust.get('email') or 'N/A'} | Status: {cust.get('status')}", font=Theme.FONT_SMALL, bg=Theme.BG_MAIN, fg=Theme.TEXT_SECONDARY).pack(anchor=tk.W, pady=(0, 10))

            card_box = tk.Frame(frame, bg=Theme.BG_CARD, padx=14, pady=12, highlightthickness=1, highlightbackground=Theme.BORDER_COLOR)
            card_box.pack(fill=tk.BOTH, expand=True, pady=(0, 10))

            tk.Label(card_box, text=f"Bank Accounts ({len(accs)}):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
            for a in accs:
                tk.Label(card_box, text=f"  • {a['account_id']} ({a['account_type']}): ${a['balance']:,.2f} [{a['status']}]", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS).pack(anchor=tk.W)

            tk.Label(card_box, text=f"\nLinked Cards ({len(cards)}):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
            for c in cards:
                tk.Label(card_box, text=f"  • {c['masked_pan']} ({c['card_network']}) [{c['status']}]", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.INFO).pack(anchor=tk.W)

            tk.Label(card_box, text=f"\nRecent Transactions ({len(dossier.get('recent_transactions', []))}):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
            for t in dossier.get("recent_transactions", [])[:5]:
                tk.Label(card_box, text=f"  • {t['transaction_id'][:16]}...: ${t['amount']:,.2f} ({t['transaction_type']}) [{t['status']}]", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_SECONDARY).pack(anchor=tk.W)

            btn_close = tk.Button(frame, text="Close Dossier", command=modal.destroy, font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD_ALT, fg=Theme.TEXT_PRIMARY, relief=tk.FLAT, padx=14, pady=6, cursor="hand2")
            btn_close.pack(anchor=tk.E)
        except Exception as e:
            messagebox.showerror("Dossier Error", str(e))

    def show_operations_report_dialog(self):
        messagebox.showinfo("Operational Reporting", "Operational Customer Reports: Search customers in directory below or select a record and click 'Customer Dossier' for a comprehensive operational ledger report.")
