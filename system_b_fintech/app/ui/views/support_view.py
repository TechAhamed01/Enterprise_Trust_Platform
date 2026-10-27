"""
Customer Help Desk & Ticketing View (Phase 15-C)
Provides retail customer service desk:
- Support inquiry ticket submission with categories and priority flags.
- Real-time ticket status tracking and message thread preview.
- Status breakdown metrics (Open, In Progress, Resolved).
"""

import tkinter as tk
from tkinter import ttk, messagebox
from typing import Optional, Callable
from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.controllers.customer_controller import CustomerController

class SupportView(BaseView):
    def __init__(self, parent, session: SessionData, **kwargs):
        super().__init__(
            parent,
            title="Help Desk & Support Inquiries",
            subtitle="Customer inquiries, issue escalation, and ticket resolution tracking",
            icon="🎧",
            **kwargs
        )
        self.session = session
        self.controller = CustomerController()
        self.tickets_data = []

        self.build_ui()
        self.load_tickets()

    def build_ui(self):
        # 1. Summary Stat Pills
        self.pills_frame = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        self.pills_frame.pack(fill=tk.X, pady=(0, 16))

        self.card_total = self.create_stat_pill(self.pills_frame, "Total Inquiries", "0", Theme.ACCENT_PRIMARY)
        self.card_total.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))

        self.card_open = self.create_stat_pill(self.pills_frame, "Open Tickets", "0", Theme.WARNING)
        self.card_open.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))

        self.card_resolved = self.create_stat_pill(self.pills_frame, "Resolved Tickets", "0", Theme.SUCCESS)
        self.card_resolved.pack(side=tk.LEFT, fill=tk.X, expand=True)

        # 2. Two-Column Layout
        container = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        container.pack(fill=tk.BOTH, expand=True)

        left_col = tk.Frame(container, bg=Theme.BG_MAIN)
        left_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 16))

        right_col = tk.Frame(container, bg=Theme.BG_MAIN, width=380)
        right_col.pack(side=tk.RIGHT, fill=tk.BOTH, expand=False)

        # -------------------------------------------------------------
        # Left Column: Tickets Table & Message Preview Card
        # -------------------------------------------------------------
        card_table = self.create_card(left_col, padding=16)
        card_table.pack(fill=tk.BOTH, expand=True, pady=(0, 14))

        top_bar = tk.Frame(card_table, bg=Theme.BG_CARD)
        top_bar.pack(fill=tk.X, pady=(0, 8))

        tk.Label(top_bar, text="Submitted Support Tickets", font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT)

        filter_box = tk.Frame(top_bar, bg=Theme.BG_CARD)
        filter_box.pack(side=tk.RIGHT)

        tk.Label(filter_box, text="Filter:", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_DIM).pack(side=tk.LEFT, padx=(0, 4))
        self.filter_var = tk.StringVar(value="ALL")
        self.cb_filter = ttk.Combobox(filter_box, textvariable=self.filter_var, values=["ALL", "OPEN", "IN_PROGRESS", "RESOLVED", "CLOSED"], state="readonly", width=12, font=Theme.FONT_SMALL)
        self.cb_filter.pack(side=tk.LEFT)
        self.cb_filter.bind("<<ComboboxSelected>>", lambda e: self.load_tickets())

        self.lbl_table_status = tk.Label(card_table, text="", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_table_status.pack(anchor=tk.W, pady=(0, 6))

        tbl_frame = tk.Frame(card_table, bg=Theme.BG_CARD)
        tbl_frame.pack(fill=tk.BOTH, expand=True)

        cols = ("id", "subject", "category", "priority", "status", "created_at")
        self.tree_tickets = ttk.Treeview(tbl_frame, columns=cols, show="headings", height=6)
        self.tree_tickets.heading("id", text="Ticket ID")
        self.tree_tickets.heading("subject", text="Subject")
        self.tree_tickets.heading("category", text="Category")
        self.tree_tickets.heading("priority", text="Priority")
        self.tree_tickets.heading("status", text="Status")
        self.tree_tickets.heading("created_at", text="Submitted")

        self.tree_tickets.column("id", width=100, anchor=tk.W)
        self.tree_tickets.column("subject", width=180, anchor=tk.W)
        self.tree_tickets.column("category", width=120, anchor=tk.W)
        self.tree_tickets.column("priority", width=80, anchor=tk.CENTER)
        self.tree_tickets.column("status", width=90, anchor=tk.CENTER)
        self.tree_tickets.column("created_at", width=120, anchor=tk.CENTER)
        self.tree_tickets.pack(fill=tk.BOTH, expand=True)
        self.tree_tickets.bind("<<TreeviewSelect>>", self.on_ticket_selected)

        # Ticket Message Detail Preview Card
        card_preview = self.create_card(left_col, padding=14)
        card_preview.pack(fill=tk.X)

        tk.Label(card_preview, text="Ticket Message Details", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 6))
        self.txt_preview = tk.Text(card_preview, height=4, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, relief=tk.FLAT, wrap=tk.WORD, state=tk.DISABLED)
        self.txt_preview.pack(fill=tk.X)

        # -------------------------------------------------------------
        # Right Column: Submit New Ticket Card
        # -------------------------------------------------------------
        card_form = self.create_card(right_col, padding=20)
        card_form.pack(fill=tk.BOTH, expand=True)

        tk.Label(card_form, text="Submit Support Inquiry", font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        tk.Label(card_form, text="Direct communication channel with TrustBank Operations.", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_MUTED).pack(anchor=tk.W, pady=(0, 14))

        self.lbl_form_status = tk.Label(card_form, text="", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_form_status.pack(anchor=tk.W, pady=(0, 6))

        # Subject
        tk.Label(card_form, text="Subject / Brief Summary:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        self.ent_subject = tk.Entry(card_form, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, relief=tk.FLAT)
        self.ent_subject.pack(fill=tk.X, pady=(0, 12), ipady=3)

        # Category
        tk.Label(card_form, text="Inquiry Category:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        self.cat_var = tk.StringVar(value="Account Access & Security")
        self.cb_cat = ttk.Combobox(
            card_form,
            textvariable=self.cat_var,
            values=[
                "Account Access & Security",
                "Transaction Dispute & Chargeback",
                "Cards & Debit Facilities",
                "Digital Wallet & Top-up",
                "Retail Loans & EMI Queries",
                "Mutual Funds & Wealth Services",
                "General Support"
            ],
            state="readonly",
            font=Theme.FONT_BODY
        )
        self.cb_cat.pack(fill=tk.X, pady=(0, 12), ipady=3)

        # Priority
        tk.Label(card_form, text="Priority Level:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        self.prio_var = tk.StringVar(value="MEDIUM")
        self.cb_prio = ttk.Combobox(
            card_form,
            textvariable=self.prio_var,
            values=["LOW", "MEDIUM", "HIGH", "URGENT"],
            state="readonly",
            font=Theme.FONT_BODY
        )
        self.cb_prio.pack(fill=tk.X, pady=(0, 12), ipady=3)

        # Message Body
        tk.Label(card_form, text="Message Description:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        self.txt_msg = tk.Text(card_form, height=5, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, relief=tk.FLAT, wrap=tk.WORD)
        self.txt_msg.pack(fill=tk.X, pady=(0, 16))

        # Submit Button
        btn_submit = tk.Button(
            card_form,
            text="🚀 Submit Support Ticket",
            command=self.submit_ticket,
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.ACCENT_PRIMARY,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=14,
            pady=8,
            cursor="hand2"
        )
        btn_submit.pack(fill=tk.X)

    def load_tickets(self):
        f = self.filter_var.get()
        try:
            self.tickets_data = self.controller.get_support_tickets(self.session, status=f)
            for row in self.tree_tickets.get_children():
                self.tree_tickets.delete(row)

            total_cnt = len(self.tickets_data)
            open_cnt = 0
            resolved_cnt = 0

            for t in self.tickets_data:
                status = t.get("status", "OPEN")
                if status in ("OPEN", "IN_PROGRESS"):
                    open_cnt += 1
                elif status in ("RESOLVED", "CLOSED"):
                    resolved_cnt += 1

                created_str = t["created_at"].strftime("%Y-%m-%d %H:%M") if t.get("created_at") else "—"

                self.tree_tickets.insert(
                    "",
                    tk.END,
                    iid=t["ticket_id"],
                    values=(
                        t["ticket_id"],
                        t["subject"],
                        t["category"],
                        t.get("priority", "MEDIUM"),
                        status,
                        created_str
                    )
                )

            self.card_total.winfo_children()[1].config(text=str(total_cnt))
            self.card_open.winfo_children()[1].config(text=str(open_cnt))
            self.card_resolved.winfo_children()[1].config(text=str(resolved_cnt))

        except Exception as e:
            self.lbl_table_status.config(text=f"Error loading support tickets: {e}", fg=Theme.DANGER)

    def on_ticket_selected(self, event):
        sel = self.tree_tickets.selection()
        if not sel:
            return

        ticket_id = sel[0]
        match = next((t for t in self.tickets_data if t["ticket_id"] == ticket_id), None)
        if match:
            self.txt_preview.config(state=tk.NORMAL)
            self.txt_preview.delete("1.0", tk.END)
            preview_content = f"Subject: {match['subject']}\nCategory: {match['category']} | Priority: {match['priority']} | Status: {match['status']}\n\n{match.get('message', '')}"
            self.txt_preview.insert(tk.END, preview_content)
            self.txt_preview.config(state=tk.DISABLED)

    def submit_ticket(self):
        subject = self.ent_subject.get().strip()
        cat = self.cat_var.get().strip()
        prio = self.prio_var.get().strip()
        msg = self.txt_msg.get("1.0", tk.END).strip()

        if not subject:
            messagebox.showwarning("Validation Error", "Ticket subject cannot be empty.")
            return

        if not msg:
            messagebox.showwarning("Validation Error", "Please provide a detailed message for your inquiry.")
            return

        try:
            res = self.controller.create_support_ticket(
                session=self.session,
                subject=subject,
                category=cat,
                message=msg,
                priority=prio
            )
            self.lbl_form_status.config(
                text=f"✓ Ticket '{res['ticket_id']}' submitted successfully!",
                fg=Theme.SUCCESS
            )
            self.ent_subject.delete(0, tk.END)
            self.txt_msg.delete("1.0", tk.END)
            self.load_tickets()
        except Exception as e:
            self.lbl_form_status.config(text=f"Submission failed: {e}", fg=Theme.DANGER)
            messagebox.showerror("Submission Error", str(e))
