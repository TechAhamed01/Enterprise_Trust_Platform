"""
Loans, Credit & EMI Schedules View (Phase 15-C)
Provides retail lending management:
- Active loans directory and outstanding balances.
- Real-time EMI amortization calculator.
- Loan application submission.
- Atomic loan installment repayments from linked bank accounts.
"""

import tkinter as tk
from tkinter import ttk, messagebox
from typing import Optional, Callable
from decimal import Decimal, InvalidOperation

from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.controllers.customer_controller import CustomerController

class LoansView(BaseView):
    def __init__(self, parent, session: SessionData, **kwargs):
        super().__init__(
            parent,
            title="Loans, Credit & EMI Schedules",
            subtitle="Retail lending facilities, EMI amortization calculator, and loan repayment engine",
            icon="💰",
            **kwargs
        )
        self.session = session
        self.controller = CustomerController()
        self.loans_data = []
        self.user_accounts = []

        self.build_ui()
        self.load_loans()
        self.load_bank_accounts()

    def build_ui(self):
        container = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        container.pack(fill=tk.BOTH, expand=True)

        left_col = tk.Frame(container, bg=Theme.BG_MAIN)
        left_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 16))

        right_col = tk.Frame(container, bg=Theme.BG_MAIN, width=420)
        right_col.pack(side=tk.RIGHT, fill=tk.BOTH, expand=False)

        # -------------------------------------------------------------
        # Left Column: Active Loans Ledger & Repayment Card
        # -------------------------------------------------------------
        # 1. Active Loans Card
        card_loans = self.create_card(left_col, padding=20)
        card_loans.pack(fill=tk.BOTH, expand=True, pady=(0, 16))

        tk.Label(card_loans, text="Active Loan Accounts", font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        self.lbl_status = tk.Label(card_loans, text="", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_status.pack(anchor=tk.W, pady=(0, 8))

        tbl_frame = tk.Frame(card_loans, bg=Theme.BG_CARD)
        tbl_frame.pack(fill=tk.BOTH, expand=True)

        cols = ("id", "principal", "outstanding", "rate", "emi", "status")
        self.tree_loans = ttk.Treeview(tbl_frame, columns=cols, show="headings", height=6)
        self.tree_loans.heading("id", text="Loan ID")
        self.tree_loans.heading("principal", text="Principal ($)")
        self.tree_loans.heading("outstanding", text="Outstanding ($)")
        self.tree_loans.heading("rate", text="Rate (%)")
        self.tree_loans.heading("emi", text="Monthly EMI ($)")
        self.tree_loans.heading("status", text="Status")

        self.tree_loans.column("id", width=120, anchor=tk.W)
        self.tree_loans.column("principal", width=110, anchor=tk.E)
        self.tree_loans.column("outstanding", width=110, anchor=tk.E)
        self.tree_loans.column("rate", width=80, anchor=tk.CENTER)
        self.tree_loans.column("emi", width=110, anchor=tk.E)
        self.tree_loans.column("status", width=90, anchor=tk.CENTER)
        self.tree_loans.pack(fill=tk.BOTH, expand=True)

        # 2. Loan Repayment Card
        card_repay = self.create_card(left_col, padding=16)
        card_repay.pack(fill=tk.X)

        tk.Label(card_repay, text="💳 Repay Loan Installment", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))

        repay_row = tk.Frame(card_repay, bg=Theme.BG_CARD)
        repay_row.pack(fill=tk.X, pady=(4, 0))

        tk.Label(repay_row, text="From Bank Account:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT, padx=(0, 6))
        self.repay_acc_var = tk.StringVar()
        self.cb_repay_acc = ttk.Combobox(repay_row, textvariable=self.repay_acc_var, state="readonly", font=Theme.FONT_BODY, width=16)
        self.cb_repay_acc.pack(side=tk.LEFT, padx=(0, 12))

        tk.Label(repay_row, text="Amount ($):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT, padx=(0, 6))
        self.ent_repay_amt = tk.Entry(repay_row, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.ACCENT_PRIMARY, width=12, relief=tk.FLAT)
        self.ent_repay_amt.pack(side=tk.LEFT, padx=(0, 14), ipady=4)
        self.ent_repay_amt.insert(0, "500.00")

        btn_repay = tk.Button(
            repay_row,
            text="⚡ Submit Repayment",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.SUCCESS,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=14,
            pady=4,
            cursor="hand2",
            command=self.execute_repayment
        )
        btn_repay.pack(side=tk.LEFT)

        # -------------------------------------------------------------
        # Right Column: EMI Calculator & Loan Application
        # -------------------------------------------------------------
        card_calc = self.create_card(right_col, padding=20)
        card_calc.pack(fill=tk.BOTH, expand=True)

        tk.Label(card_calc, text="EMI Calculator & Loan Application", font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        tk.Label(card_calc, text="Simulate loan payments or submit an application instantly.", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_SECONDARY).pack(anchor=tk.W, pady=(0, 14))

        self.lbl_calc_result = tk.Label(card_calc, text="Monthly EMI: $0.00", font=(Theme.FONT_FAMILY, 16, "bold"), bg=Theme.BG_CARD, fg=Theme.ACCENT_PRIMARY)
        self.lbl_calc_result.pack(anchor=tk.W, pady=(0, 12))

        # Loan Amount
        tk.Label(card_calc, text="Requested Loan Principal ($ USD):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.ent_calc_p = tk.Entry(card_calc, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, insertbackground=Theme.TEXT_PRIMARY, relief=tk.FLAT)
        self.ent_calc_p.pack(fill=tk.X, ipady=4, pady=(0, 8))
        self.ent_calc_p.insert(0, "10000.00")

        # Interest Rate %
        tk.Label(card_calc, text="Annual Interest Rate (%):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.ent_calc_r = tk.Entry(card_calc, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, insertbackground=Theme.TEXT_PRIMARY, relief=tk.FLAT)
        self.ent_calc_r.pack(fill=tk.X, ipady=4, pady=(0, 8))
        self.ent_calc_r.insert(0, "8.50")

        # Tenure Months
        tk.Label(card_calc, text="Loan Tenure (Months):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.ent_calc_n = tk.Entry(card_calc, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, insertbackground=Theme.TEXT_PRIMARY, relief=tk.FLAT)
        self.ent_calc_n.pack(fill=tk.X, ipady=4, pady=(0, 14))
        self.ent_calc_n.insert(0, "12")

        btn_box = tk.Frame(card_calc, bg=Theme.BG_CARD)
        btn_box.pack(fill=tk.X, pady=(0, 12))

        btn_compute = tk.Button(
            btn_box,
            text="🧮 Compute EMI",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.TEXT_PRIMARY,
            relief=tk.FLAT,
            padx=12,
            pady=6,
            cursor="hand2",
            command=self.compute_emi
        )
        btn_compute.pack(side=tk.LEFT, padx=(0, 8))

        btn_apply = tk.Button(
            btn_box,
            text="🚀 Apply for Loan",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.ACCENT_PRIMARY,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=14,
            pady=6,
            cursor="hand2",
            command=self.apply_loan
        )
        btn_apply.pack(side=tk.LEFT)

    def load_loans(self):
        """Loads loans for the customer."""
        try:
            loans = self.controller.get_loans(self.session)
            self.loans_data = loans

            for item in self.tree_loans.get_children():
                self.tree_loans.delete(item)

            for l in loans:
                st = l.get("status") or "ACTIVE"
                status_text = "🟢 ACTIVE" if st == "ACTIVE" else "✓ REPAID"
                self.tree_loans.insert("", tk.END, iid=l["loan_id"], values=(
                    l["loan_id"],
                    f"${l['loan_amount']:,.2f}",
                    f"${l['outstanding_balance']:,.2f}",
                    f"{l['interest_rate']:.2f}%",
                    f"${l.get('estimated_emi', Decimal('0')):,.2f}",
                    status_text
                ))
            self.lbl_status.config(text=f"Loaded {len(loans)} loan contract(s).", fg=Theme.TEXT_SECONDARY)
        except Exception as e:
            self.lbl_status.config(text=f"Error loading loans: {e}", fg=Theme.DANGER)

    def load_bank_accounts(self):
        """Loads accounts for repayment dropdown."""
        try:
            accs = self.controller.get_accounts(self.session)
            self.user_accounts = accs
            vals = [a["account_id"] for a in accs if a.get("status") == "ACTIVE"]
            self.cb_repay_acc["values"] = vals
            if vals:
                self.cb_repay_acc.current(0)
        except Exception as e:
            pass

    def compute_emi(self):
        try:
            p = Decimal(self.ent_calc_p.get().strip())
            r = Decimal(self.ent_calc_r.get().strip())
            n = int(self.ent_calc_n.get().strip())
            emi = self.controller.calculate_emi(p, r, n)
            self.lbl_calc_result.config(text=f"Monthly EMI: ${emi:,.4f}", fg=Theme.ACCENT_PRIMARY)
        except Exception as e:
            self.lbl_calc_result.config(text=f"Error: {e}", fg=Theme.DANGER)

    def apply_loan(self):
        try:
            p = Decimal(self.ent_calc_p.get().strip())
            r = Decimal(self.ent_calc_r.get().strip())
            n = int(self.ent_calc_n.get().strip())
            res = self.controller.apply_for_loan(self.session, loan_amount=p, interest_rate=r, tenure_months=n)
            messagebox.showinfo("Loan Approved", f"Loan contract '{res['loan_id']}' approved successfully!\nMonthly EMI: ${res['estimated_emi']:,.4f}")
            self.load_loans()
        except Exception as e:
            messagebox.showerror("Application Error", f"Failed to apply for loan: {e}")

    def execute_repayment(self):
        selected = self.tree_loans.selection()
        if not selected:
            messagebox.showwarning("Selection Required", "Please select a loan from the table first.")
            return

        lid = selected[0]
        aid = self.repay_acc_var.get().strip()
        if not aid:
            messagebox.showwarning("Account Required", "Please select a funding bank account.")
            return

        amt_str = self.ent_repay_amt.get().strip()
        try:
            amt = Decimal(amt_str)
            res = self.controller.repay_loan(self.session, loan_id=lid, bank_account_id=aid, amount=amt)
            self.lbl_status.config(
                text=f"✓ Repaid ${res['amount_paid']:,.4f} on {lid}! Outstanding: ${res['remaining_outstanding_balance']:,.4f}",
                fg=Theme.SUCCESS
            )
            self.load_loans()
        except Exception as e:
            self.lbl_status.config(text=f"Repayment failed: {e}", fg=Theme.DANGER)
