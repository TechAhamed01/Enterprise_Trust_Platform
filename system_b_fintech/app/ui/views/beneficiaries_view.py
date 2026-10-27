"""
Beneficiary Whitelist & Recipient Directory View
Manages approved external payee accounts:
- Add new beneficiary with IFSC validation and duplicate check.
- Remove beneficiary with soft deactivation.
- Quick-Transfer shortcut integrating directly with the secure transfer engine.
"""

import tkinter as tk
from tkinter import ttk, messagebox
from typing import Optional, Callable
from decimal import Decimal

from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.controllers.customer_controller import CustomerController

class BeneficiariesView(BaseView):
    def __init__(self, parent, session: SessionData, on_navigate: Optional[Callable[[str], None]] = None, **kwargs):
        super().__init__(
            parent,
            title="Beneficiary Whitelist & Payee Directory",
            subtitle="Manage verified recipient accounts with IFSC validation and secure quick-transfer shortcuts",
            icon="👥",
            **kwargs
        )
        self.session = session
        self.on_navigate = on_navigate
        self.controller = CustomerController()
        self.beneficiaries_data = []
        self.user_accounts = []

        self.build_ui()
        self.load_beneficiaries()
        self.load_user_accounts()

    def build_ui(self):
        container = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        container.pack(fill=tk.BOTH, expand=True)

        left_col = tk.Frame(container, bg=Theme.BG_MAIN)
        left_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 16))

        right_col = tk.Frame(container, bg=Theme.BG_MAIN, width=380)
        right_col.pack(side=tk.RIGHT, fill=tk.BOTH, expand=False)

        # -------------------------------------------------------------
        # Left Column: Payee Directory Table & Quick Transfer Form
        # -------------------------------------------------------------
        # 1. Directory Card
        card_dir = self.create_card(left_col, padding=20)
        card_dir.pack(fill=tk.BOTH, expand=True, pady=(0, 16))

        top_dir = tk.Frame(card_dir, bg=Theme.BG_CARD)
        top_dir.pack(fill=tk.X, pady=(0, 10))

        tk.Label(top_dir, text="Approved Beneficiary Payees", font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT)

        btn_remove = tk.Button(
            top_dir,
            text="🗑️ Remove Selected",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.DANGER_BG,
            fg=Theme.DANGER,
            relief=tk.FLAT,
            padx=10,
            pady=4,
            cursor="hand2",
            command=self.remove_selected_beneficiary
        )
        btn_remove.pack(side=tk.RIGHT)

        self.lbl_status = tk.Label(card_dir, text="", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_status.pack(anchor=tk.W, pady=(0, 8))

        # Directory Table
        tbl_frame = tk.Frame(card_dir, bg=Theme.BG_CARD)
        tbl_frame.pack(fill=tk.BOTH, expand=True)

        cols = ("name", "acc_id", "ifsc", "status")
        self.tree = ttk.Treeview(tbl_frame, columns=cols, show="headings", height=7)
        self.tree.heading("name", text="Recipient Name")
        self.tree.heading("acc_id", text="Account Number")
        self.tree.heading("ifsc", text="IFSC Code")
        self.tree.heading("status", text="Whitelist Status")

        self.tree.column("name", width=160, anchor=tk.W)
        self.tree.column("acc_id", width=130, anchor=tk.W)
        self.tree.column("ifsc", width=110, anchor=tk.W)
        self.tree.column("status", width=90, anchor=tk.CENTER)
        self.tree.pack(fill=tk.BOTH, expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.on_beneficiary_selected)

        # 2. Quick Transfer Shortcut Card
        card_quick = self.create_card(left_col, padding=16)
        card_quick.pack(fill=tk.X)

        tk.Label(card_quick, text="⚡ Quick-Transfer to Selected Payee", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 2))
        tk.Label(card_quick, text="Delegates directly through the secure transfer controller with row locking and audit logging.", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_SECONDARY).pack(anchor=tk.W, pady=(0, 10))

        quick_row = tk.Frame(card_quick, bg=Theme.BG_CARD)
        quick_row.pack(fill=tk.X)

        # From Account
        tk.Label(quick_row, text="From Account:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT, padx=(0, 6))
        self.quick_from_var = tk.StringVar()
        self.cb_quick_from = ttk.Combobox(quick_row, textvariable=self.quick_from_var, state="readonly", font=Theme.FONT_BODY, width=16)
        self.cb_quick_from.pack(side=tk.LEFT, padx=(0, 12))

        # Amount
        tk.Label(quick_row, text="Amount ($):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT, padx=(0, 6))
        self.ent_quick_amt = tk.Entry(quick_row, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.ACCENT_PRIMARY, width=12, relief=tk.FLAT)
        self.ent_quick_amt.pack(side=tk.LEFT, padx=(0, 14), ipady=4)
        self.ent_quick_amt.insert(0, "50.00")

        # Transfer Button
        btn_quick_send = tk.Button(
            quick_row,
            text="🚀 Send Now",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.ACCENT_PRIMARY,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=14,
            pady=4,
            cursor="hand2",
            command=self.execute_quick_transfer
        )
        btn_quick_send.pack(side=tk.LEFT)

        # -------------------------------------------------------------
        # Right Column: Add Beneficiary Form
        # -------------------------------------------------------------
        card_add = self.create_card(right_col, padding=20)
        card_add.pack(fill=tk.BOTH, expand=True)

        tk.Label(card_add, text="Register New Beneficiary", font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        tk.Label(card_add, text="Add a verified account for instant transfers and scheduled recurring payouts.", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_SECONDARY).pack(anchor=tk.W, pady=(0, 16))

        self.lbl_add_status = tk.Label(card_add, text="", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_add_status.pack(anchor=tk.W, pady=(0, 8))

        # Payee Legal Name
        tk.Label(card_add, text="Beneficiary Full Legal Name:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.ent_add_name = tk.Entry(card_add, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, insertbackground=Theme.TEXT_PRIMARY, relief=tk.FLAT)
        self.ent_add_name.pack(fill=tk.X, ipady=6, pady=(0, 10))

        # Account Number
        tk.Label(card_add, text="Destination Account Number:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.ent_add_acc = tk.Entry(card_add, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, insertbackground=Theme.TEXT_PRIMARY, relief=tk.FLAT)
        self.ent_add_acc.pack(fill=tk.X, ipady=6, pady=(0, 10))

        # IFSC Code
        tk.Label(card_add, text="Bank Branch IFSC Code (e.g. TB001):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.ent_add_ifsc = tk.Entry(card_add, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, insertbackground=Theme.TEXT_PRIMARY, relief=tk.FLAT)
        self.ent_add_ifsc.pack(fill=tk.X, ipady=6, pady=(0, 18))
        self.ent_add_ifsc.insert(0, "TB001")

        # Submit Add Button
        btn_add = tk.Button(
            card_add,
            text="➕ Whitelist Beneficiary",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.SUCCESS,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=16,
            pady=8,
            cursor="hand2",
            command=self.submit_add_beneficiary
        )
        btn_add.pack(anchor=tk.W)

    def load_beneficiaries(self):
        """Fetches active beneficiaries from CustomerController."""
        try:
            b_list = self.controller.get_beneficiaries(self.session)
            self.beneficiaries_data = b_list

            for item in self.tree.get_children():
                self.tree.delete(item)

            for b in b_list:
                self.tree.insert("", tk.END, iid=str(b["beneficiary_id"]), values=(
                    b["beneficiary_name"],
                    b["beneficiary_account_id"],
                    b["ifsc_code"],
                    "🟢 ACTIVE"
                ))
            self.lbl_status.config(text=f"Loaded {len(b_list)} approved payee(s).", fg=Theme.TEXT_SECONDARY)
        except Exception as e:
            self.lbl_status.config(text=f"Error loading payees: {e}", fg=Theme.DANGER)

    def load_user_accounts(self):
        """Loads customer's own active accounts for the quick-transfer dropdown."""
        try:
            accs = self.controller.get_accounts(self.session)
            self.user_accounts = accs
            vals = [a["account_id"] for a in accs if a.get("status") == "ACTIVE"]
            self.cb_quick_from["values"] = vals
            if vals:
                self.cb_quick_from.current(0)
        except Exception as e:
            pass

    def on_beneficiary_selected(self, event=None):
        pass

    def submit_add_beneficiary(self):
        name = self.ent_add_name.get().strip()
        acc = self.ent_add_acc.get().strip()
        ifsc = self.ent_add_ifsc.get().strip()

        try:
            res = self.controller.add_beneficiary(
                self.session,
                beneficiary_account_id=acc,
                beneficiary_name=name,
                ifsc_code=ifsc
            )
            self.lbl_add_status.config(text=f"✓ Payee '{name}' registered successfully.", fg=Theme.SUCCESS)
            self.ent_add_name.delete(0, tk.END)
            self.ent_add_acc.delete(0, tk.END)
            self.load_beneficiaries()
        except Exception as e:
            self.lbl_add_status.config(text=f"Error: {e}", fg=Theme.DANGER)

    def remove_selected_beneficiary(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showwarning("Selection Required", "Please select a beneficiary payee to remove.")
            return

        b_id = selected[0]
        item = self.tree.item(b_id)
        name = item["values"][0]

        if not messagebox.askyesno("Confirm Removal", f"Are you sure you want to remove '{name}' from your whitelist?"):
            return

        try:
            self.controller.remove_beneficiary(self.session, beneficiary_id=b_id)
            self.lbl_status.config(text=f"✓ Payee '{name}' removed successfully.", fg=Theme.SUCCESS)
            self.load_beneficiaries()
        except Exception as e:
            self.lbl_status.config(text=f"Error: {e}", fg=Theme.DANGER)

    def execute_quick_transfer(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showwarning("Selection Required", "Please select a recipient from the directory table above.")
            return

        b_id = selected[0]
        from_acc = self.quick_from_var.get().strip()
        if not from_acc:
            messagebox.showwarning("Account Required", "Please select a funding source account.")
            return

        amt_str = self.ent_quick_amt.get().strip()
        try:
            amt = Decimal(amt_str)
            tx_id = self.controller.quick_transfer_to_beneficiary(
                session=self.session,
                from_account_id=from_acc,
                beneficiary_id=b_id,
                amount=amt
            )
            self.lbl_status.config(text=f"✓ Quick-Transfer of ${amt:,.4f} completed! (TX: {tx_id})", fg=Theme.SUCCESS)
        except Exception as e:
            self.lbl_status.config(text=f"Transfer failed: {e}", fg=Theme.DANGER)
