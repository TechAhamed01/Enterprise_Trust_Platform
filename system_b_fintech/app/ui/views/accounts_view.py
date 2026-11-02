"""
Multi-Account Ledger View
Displays accurate account summaries, real-time balance aggregation,
account-type filtering, nickname/branch routing, and freeze/unfreeze controls.
"""

import tkinter as tk
from tkinter import ttk, messagebox
from typing import Optional, Callable
from decimal import Decimal

from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.controllers.customer_controller import CustomerController

class AccountsView(BaseView):
    def __init__(self, parent, session: SessionData, **kwargs):
        super().__init__(
            parent,
            title="Multi-Account Ledger & Balances",
            subtitle="Real-time multi-account balances, branch routing, and instant account freeze controls",
            icon="💳",
            **kwargs
        )
        self.session = session
        self.controller = CustomerController()
        self.accounts_data = []

        # Right-aligned header Refresh Button
        self.btn_refresh = tk.Button(
            self.header_actions,
            text="🔄 Refresh",
            command=self.load_accounts,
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

        self.build_ui()
        self.load_accounts()

    def build_ui(self):
        # 1. Metric Stat Pills Row
        self.pills_frame = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        self.pills_frame.pack(fill=tk.X, pady=(0, 16))

        self.card_total = self.create_stat_pill(self.pills_frame, "Total Portfolio Balance", "$0.0000", Theme.SUCCESS)
        self.card_total.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))

        self.card_active = self.create_stat_pill(self.pills_frame, "Active Accounts", "0", Theme.ACCENT_PRIMARY)
        self.card_active.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))

        self.card_frozen = self.create_stat_pill(self.pills_frame, "Frozen Accounts", "0", Theme.WARNING)
        self.card_frozen.pack(side=tk.LEFT, fill=tk.X, expand=True)

        # 2. Main Ledger Card
        main_card = self.create_card(self.content_container, padding=20)
        main_card.pack(fill=tk.BOTH, expand=True)

        # Controls Bar (Filter + Freeze Action)
        ctrl_bar = tk.Frame(main_card, bg=Theme.BG_CARD)
        ctrl_bar.pack(fill=tk.X, pady=(0, 14))

        tk.Label(ctrl_bar, text="Filter by Type:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT, padx=(0, 8))
        self.filter_var = tk.StringVar(value="ALL")
        self.cb_filter = ttk.Combobox(
            ctrl_bar,
            textvariable=self.filter_var,
            values=["ALL", "SAVINGS", "CURRENT"],
            state="readonly",
            font=Theme.FONT_BODY,
            width=14
        )
        self.cb_filter.pack(side=tk.LEFT, padx=(0, 16))
        self.cb_filter.bind("<<ComboboxSelected>>", lambda e: self.load_accounts())

        # Freeze / Unfreeze Action Buttons
        self.btn_freeze = tk.Button(
            ctrl_bar,
            text="❄️ Freeze Selected",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.DANGER_BG,
            fg=Theme.DANGER,
            activebackground=Theme.DANGER,
            activeforeground=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=12,
            pady=4,
            cursor="hand2",
            command=lambda: self.toggle_freeze(freeze=True)
        )
        self.btn_freeze.pack(side=tk.RIGHT)

        self.btn_unfreeze = tk.Button(
            ctrl_bar,
            text="☀️ Unfreeze Selected",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.SUCCESS_BG,
            fg=Theme.SUCCESS,
            activebackground=Theme.SUCCESS,
            activeforeground=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=12,
            pady=4,
            cursor="hand2",
            command=lambda: self.toggle_freeze(freeze=False)
        )
        self.btn_unfreeze.pack(side=tk.RIGHT, padx=(0, 8))

        # Status Label
        self.lbl_status = tk.Label(main_card, text="", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_status.pack(anchor=tk.W, pady=(0, 8))

        # Accounts Treeview Table
        table_frame = tk.Frame(main_card, bg=Theme.BG_CARD)
        table_frame.pack(fill=tk.BOTH, expand=True)

        columns = ("id", "type", "bank", "ifsc", "balance", "status")
        self.tree = ttk.Treeview(table_frame, columns=columns, show="headings", height=10)
        self.tree.heading("id", text="Account Number")
        self.tree.heading("type", text="Account Type")
        self.tree.heading("bank", text="Financial Institution")
        self.tree.heading("ifsc", text="IFSC Branch Code")
        self.tree.heading("balance", text="Ledger Balance (USD)")
        self.tree.heading("status", text="Account Status")

        self.tree.column("id", width=140, anchor=tk.W)
        self.tree.column("type", width=120, anchor=tk.W)
        self.tree.column("bank", width=160, anchor=tk.W)
        self.tree.column("ifsc", width=120, anchor=tk.W)
        self.tree.column("balance", width=160, anchor=tk.E)
        self.tree.column("status", width=110, anchor=tk.CENTER)

        self.tree.pack(fill=tk.BOTH, expand=True)

    def load_accounts(self):
        """Fetches accounts matching the active filter and refreshes metrics."""
        flt = self.filter_var.get()
        try:
            summary = self.controller.get_account_summary(self.session)
            # Update summary metrics
            tot_bal = summary["total_balance"]
            for child in self.card_total.winfo_children():
                if isinstance(child, tk.Label) and child.cget("font") == Theme.FONT_TITLE:
                    child.config(text=f"${tot_bal:,.4f}")

            for child in self.card_active.winfo_children():
                if isinstance(child, tk.Label) and child.cget("font") == Theme.FONT_TITLE:
                    child.config(text=str(summary["active_accounts"]))

            for child in self.card_frozen.winfo_children():
                if isinstance(child, tk.Label) and child.cget("font") == Theme.FONT_TITLE:
                    child.config(text=str(summary["frozen_accounts"]))

            # Load filtered accounts
            accounts = self.controller.get_accounts(self.session, account_type=flt)
            self.accounts_data = accounts

            for item in self.tree.get_children():
                self.tree.delete(item)

            for acc in accounts:
                bal = acc["balance"]
                st = acc.get("status") or "ACTIVE"
                status_icon = "🟢 ACTIVE" if st == "ACTIVE" else "❄️ FROZEN"
                self.tree.insert("", tk.END, values=(
                    acc["account_id"],
                    acc["account_type"],
                    acc["bank_name"],
                    acc["ifsc_code"],
                    f"${bal:,.4f}",
                    status_icon
                ))
            self.lbl_status.config(text=f"Loaded {len(accounts)} account(s).", fg=Theme.TEXT_SECONDARY)
        except Exception as e:
            self.lbl_status.config(text=f"Error loading accounts: {e}", fg=Theme.DANGER)

    def toggle_freeze(self, freeze: bool):
        """Freezes or unfreezes the account currently selected in the table."""
        selected = self.tree.selection()
        if not selected:
            messagebox.showwarning("Selection Required", "Please select an account row from the table first.")
            return

        item = self.tree.item(selected[0])
        acc_id = item["values"][0]
        action_verb = "freeze" if freeze else "unfreeze"

        if not messagebox.askyesno("Confirm Action", f"Are you sure you want to {action_verb} account '{acc_id}'?"):
            return

        try:
            res = self.controller.toggle_account_freeze(self.session, account_id=str(acc_id), freeze=freeze)
            status_text = "FROZEN" if freeze else "ACTIVE"
            self.lbl_status.config(text=f"✓ Account '{acc_id}' is now {status_text}.", fg=Theme.SUCCESS)
            self.load_accounts()
        except Exception as e:
            self.lbl_status.config(text=f"Error: {e}", fg=Theme.DANGER)
