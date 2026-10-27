"""
Utility Bill Payments View (Phase 15-C)
Provides retail bill management:
- View upcoming and settled utility obligations (power, water, telecom, internet).
- Filter bills by payment status (ALL, PENDING, PAID).
- Direct atomic bill settlement debited from customer bank accounts.
- Register new utility bill accounts.
"""

import tkinter as tk
from tkinter import ttk, messagebox
from typing import Optional, Callable
from decimal import Decimal, InvalidOperation

from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.controllers.customer_controller import CustomerController

class BillsView(BaseView):
    def __init__(self, parent, session: SessionData, **kwargs):
        super().__init__(
            parent,
            title="Utility Bill Payments",
            subtitle="Electricity, water, broadband, and telecom bill aggregator with direct bank account settlement",
            icon="💡",
            **kwargs
        )
        self.session = session
        self.controller = CustomerController()
        self.bills_data = []
        self.user_accounts = []

        self.build_ui()
        self.load_bank_accounts()
        self.load_bills()

    def build_ui(self):
        # 1. Summary Stats Header
        self.pills_frame = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        self.pills_frame.pack(fill=tk.X, pady=(0, 16))

        self.card_pending_due = self.create_stat_pill(self.pills_frame, "Total Pending Due", "$0.0000", Theme.DANGER)
        self.card_pending_due.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))

        self.card_pending_cnt = self.create_stat_pill(self.pills_frame, "Pending Bills", "0", Theme.WARNING)
        self.card_pending_cnt.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))

        self.card_paid_cnt = self.create_stat_pill(self.pills_frame, "Settled Bills", "0", Theme.SUCCESS)
        self.card_paid_cnt.pack(side=tk.LEFT, fill=tk.X, expand=True)

        # 2. Two-Column Layout
        container = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        container.pack(fill=tk.BOTH, expand=True)

        left_col = tk.Frame(container, bg=Theme.BG_MAIN)
        left_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 16))

        right_col = tk.Frame(container, bg=Theme.BG_MAIN, width=380)
        right_col.pack(side=tk.RIGHT, fill=tk.BOTH, expand=False)

        # -------------------------------------------------------------
        # Left Column: Bills Table & Pay Action Card
        # -------------------------------------------------------------
        card_table = self.create_card(left_col, padding=16)
        card_table.pack(fill=tk.BOTH, expand=True, pady=(0, 16))

        top_bar = tk.Frame(card_table, bg=Theme.BG_CARD)
        top_bar.pack(fill=tk.X, pady=(0, 10))

        tk.Label(top_bar, text="Utility Invoices & Bills", font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT)

        filter_frame = tk.Frame(top_bar, bg=Theme.BG_CARD)
        filter_frame.pack(side=tk.RIGHT)

        tk.Label(filter_frame, text="Filter:", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_DIM).pack(side=tk.LEFT, padx=(0, 4))
        self.filter_var = tk.StringVar(value="ALL")
        self.cb_filter = ttk.Combobox(filter_frame, textvariable=self.filter_var, values=["ALL", "PENDING", "PAID"], state="readonly", width=10, font=Theme.FONT_SMALL)
        self.cb_filter.pack(side=tk.LEFT)
        self.cb_filter.bind("<<ComboboxSelected>>", lambda e: self.load_bills())

        self.lbl_table_status = tk.Label(card_table, text="", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_table_status.pack(anchor=tk.W, pady=(0, 6))

        tbl_frame = tk.Frame(card_table, bg=Theme.BG_CARD)
        tbl_frame.pack(fill=tk.BOTH, expand=True)

        cols = ("id", "biller", "amount", "due_date", "status", "paid_at")
        self.tree_bills = ttk.Treeview(tbl_frame, columns=cols, show="headings", height=7)
        self.tree_bills.heading("id", text="Bill Ref")
        self.tree_bills.heading("biller", text="Biller / Utility Provider")
        self.tree_bills.heading("amount", text="Amount ($)")
        self.tree_bills.heading("due_date", text="Due Date")
        self.tree_bills.heading("status", text="Status")
        self.tree_bills.heading("paid_at", text="Settled On")

        self.tree_bills.column("id", width=110, anchor=tk.W)
        self.tree_bills.column("biller", width=180, anchor=tk.W)
        self.tree_bills.column("amount", width=110, anchor=tk.E)
        self.tree_bills.column("due_date", width=100, anchor=tk.CENTER)
        self.tree_bills.column("status", width=90, anchor=tk.CENTER)
        self.tree_bills.column("paid_at", width=130, anchor=tk.CENTER)
        self.tree_bills.pack(fill=tk.BOTH, expand=True)
        self.tree_bills.bind("<<TreeviewSelect>>", self.on_bill_selected)

        # Bill Payment Action Card
        card_pay = self.create_card(left_col, padding=16)
        card_pay.pack(fill=tk.X)

        tk.Label(card_pay, text="💳 Settle Selected Utility Bill", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 8))

        pay_row = tk.Frame(card_pay, bg=Theme.BG_CARD)
        pay_row.pack(fill=tk.X)

        tk.Label(pay_row, text="Funding Bank Account:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT, padx=(0, 8))
        self.pay_acc_var = tk.StringVar()
        self.cb_pay_acc = ttk.Combobox(pay_row, textvariable=self.pay_acc_var, state="readonly", font=Theme.FONT_BODY, width=18)
        self.cb_pay_acc.pack(side=tk.LEFT, padx=(0, 16))

        self.lbl_selected_bill = tk.Label(pay_row, text="No bill selected", font=Theme.FONT_BODY, bg=Theme.BG_CARD, fg=Theme.TEXT_MUTED)
        self.lbl_selected_bill.pack(side=tk.LEFT, padx=(0, 16))

        self.btn_pay = tk.Button(
            pay_row,
            text="⚡ Pay Selected Bill",
            command=self.submit_bill_payment,
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.SUCCESS,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=16,
            pady=6,
            cursor="hand2"
        )
        self.btn_pay.pack(side=tk.LEFT)

        # -------------------------------------------------------------
        # Right Column: Register New Utility Bill
        # -------------------------------------------------------------
        card_new = self.create_card(right_col, padding=20)
        card_new.pack(fill=tk.BOTH, expand=True)

        tk.Label(card_new, text="Register New Utility Bill", font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        tk.Label(card_new, text="Enter bill details for scheduled settlement.", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_MUTED).pack(anchor=tk.W, pady=(0, 16))

        self.lbl_form_status = tk.Label(card_new, text="", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_form_status.pack(anchor=tk.W, pady=(0, 8))

        # Biller Provider
        tk.Label(card_new, text="Utility Provider / Biller:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        self.biller_var = tk.StringVar()
        self.cb_biller = ttk.Combobox(
            card_new,
            textvariable=self.biller_var,
            values=[
                "National Grid Electricity",
                "Metro Municipal Water Authority",
                "FiberOptic Broadband & Telecom",
                "City Gas Distribution Corp",
                "Apex Mobile Wireless",
                "Clean Energy Solar Provider"
            ],
            font=Theme.FONT_BODY
        )
        self.cb_biller.pack(fill=tk.X, pady=(0, 14), ipady=3)
        self.cb_biller.set("National Grid Electricity")

        # Amount
        tk.Label(card_new, text="Billed Amount ($):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        self.ent_amt = tk.Entry(card_new, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, relief=tk.FLAT)
        self.ent_amt.pack(fill=tk.X, pady=(0, 14), ipady=4)
        self.ent_amt.insert(0, "125.5000")

        # Due Date
        tk.Label(card_new, text="Due Date (YYYY-MM-DD):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        self.ent_due = tk.Entry(card_new, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, relief=tk.FLAT)
        self.ent_due.pack(fill=tk.X, pady=(0, 20), ipady=4)
        from datetime import date, timedelta
        self.ent_due.insert(0, (date.today() + timedelta(days=15)).strftime("%Y-%m-%d"))

        # Submit
        btn_add = tk.Button(
            card_new,
            text="➕ Add Utility Bill",
            command=self.submit_create_bill,
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.ACCENT_PRIMARY,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=14,
            pady=8,
            cursor="hand2"
        )
        btn_add.pack(fill=tk.X)

    def load_bank_accounts(self):
        try:
            self.user_accounts = self.controller.get_bank_accounts(self.session)
            acc_opts = [f"{a['account_id']} (${a['balance']:,.2f})" for a in self.user_accounts if a.get("status") == "ACTIVE"]
            self.cb_pay_acc["values"] = acc_opts
            if acc_opts:
                self.cb_pay_acc.current(0)
        except Exception as e:
            print(f"Error loading bank accounts: {e}")

    def load_bills(self):
        status_filter = self.filter_var.get()
        try:
            self.bills_data = self.controller.get_bills(self.session, status=status_filter)
            for item in self.tree_bills.get_children():
                self.tree_bills.delete(item)

            pending_amt = Decimal('0.0000')
            pending_cnt = 0
            paid_cnt = 0

            for b in self.bills_data:
                paid_str = b["paid_at"].strftime("%Y-%m-%d %H:%M") if b.get("paid_at") else "—"
                due_str = str(b.get("due_date", "—"))
                amt = Decimal(str(b["amount"]))
                status = b.get("status", "PENDING")

                if status == "PENDING":
                    pending_amt += amt
                    pending_cnt += 1
                elif status == "PAID":
                    paid_cnt += 1

                self.tree_bills.insert(
                    "",
                    tk.END,
                    iid=b["bill_id"],
                    values=(
                        b["bill_id"],
                        b["biller_name"],
                        f"${amt:,.4f}",
                        due_str,
                        status,
                        paid_str
                    )
                )

            # Update stat pills
            self.card_pending_due.winfo_children()[1].config(text=f"${pending_amt:,.2f}")
            self.card_pending_cnt.winfo_children()[1].config(text=str(pending_cnt))
            self.card_paid_cnt.winfo_children()[1].config(text=str(paid_cnt))

            self.lbl_selected_bill.config(text="No bill selected", fg=Theme.TEXT_MUTED)

        except Exception as e:
            self.lbl_table_status.config(text=f"Error loading bills: {e}", fg=Theme.DANGER)

    def on_bill_selected(self, event):
        sel = self.tree_bills.selection()
        if not sel:
            self.lbl_selected_bill.config(text="No bill selected", fg=Theme.TEXT_MUTED)
            return

        bill_id = sel[0]
        match = next((b for b in self.bills_data if b["bill_id"] == bill_id), None)
        if match:
            if match["status"] == "PAID":
                self.lbl_selected_bill.config(text=f"Bill {bill_id} is already settled (PAID).", fg=Theme.SUCCESS)
                self.btn_pay.config(state=tk.DISABLED)
            else:
                self.lbl_selected_bill.config(text=f"Selected: {match['biller_name']} (${Decimal(str(match['amount'])):,.2f})", fg=Theme.TEXT_PRIMARY)
                self.btn_pay.config(state=tk.NORMAL)

    def submit_bill_payment(self):
        sel = self.tree_bills.selection()
        if not sel:
            messagebox.showwarning("Selection Required", "Please select a pending bill from the table to settle.")
            return

        bill_id = sel[0]
        acc_str = self.pay_acc_var.get()
        if not acc_str:
            messagebox.showwarning("Bank Account Required", "Please select a funding bank account.")
            return

        account_id = acc_str.split(" ")[0]

        try:
            res = self.controller.pay_bill(
                session=self.session,
                bill_id=bill_id,
                bank_account_id=account_id
            )
            self.lbl_table_status.config(
                text=f"✓ Bill settled successfully! TX: {res['transaction_id']}. New bank balance: ${res['new_bank_balance']:,.4f}",
                fg=Theme.SUCCESS
            )
            self.load_bank_accounts()
            self.load_bills()
        except Exception as e:
            self.lbl_table_status.config(text=f"Settlement failed: {e}", fg=Theme.DANGER)
            messagebox.showerror("Payment Error", str(e))

    def submit_create_bill(self):
        biller = self.cb_biller.get().strip()
        amt_str = self.ent_amt.get().strip()
        due_str = self.ent_due.get().strip()

        if not biller:
            messagebox.showwarning("Validation Error", "Biller provider name cannot be empty.")
            return

        try:
            amt = Decimal(amt_str)
        except (InvalidOperation, TypeError):
            messagebox.showwarning("Validation Error", "Please enter a valid numeric amount.")
            return

        try:
            new_bill = self.controller.create_bill(
                session=self.session,
                biller_name=biller,
                amount=amt,
                due_date_str=due_str
            )
            self.lbl_form_status.config(
                text=f"✓ Utility bill '{new_bill['bill_id']}' registered successfully!",
                fg=Theme.SUCCESS
            )
            self.load_bills()
        except Exception as e:
            self.lbl_form_status.config(text=f"Registration failed: {e}", fg=Theme.DANGER)
            messagebox.showerror("Bill Creation Error", str(e))
