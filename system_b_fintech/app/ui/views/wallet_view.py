"""
Digital Wallet View
Provides instant micro-transaction capabilities:
- Instant wallet funding from linked bank account (Top-Up).
- Zero-fee peer-to-peer wallet transfers (P2P).
- Wallet cash-out back to primary checking / savings ledger.
All operations execute atomically with database row-level locking.
"""

import tkinter as tk
from tkinter import ttk, messagebox
from typing import Optional, Callable
from decimal import Decimal, InvalidOperation

from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.controllers.customer_controller import CustomerController

class WalletView(BaseView):
    def __init__(self, parent, session: SessionData, **kwargs):
        super().__init__(
            parent,
            title="Digital Wallet & Instant Top-Up Engine",
            subtitle="Staged digital wallet for instant P2P micro-transactions and bank-linked reloads",
            icon="👛",
            **kwargs
        )
        self.session = session
        self.controller = CustomerController()
        self.user_accounts = []
        self.current_wallet = None

        self.build_ui()
        self.load_wallet_data()
        self.load_bank_accounts()

    def build_ui(self):
        # 1. Wallet Balance Header Card
        self.card_bal = self.create_card(self.content_container, padding=20)
        self.card_bal.pack(fill=tk.X, pady=(0, 16))

        top_row = tk.Frame(self.card_bal, bg=Theme.BG_CARD)
        top_row.pack(fill=tk.X)

        bal_info = tk.Frame(top_row, bg=Theme.BG_CARD)
        bal_info.pack(side=tk.LEFT)

        tk.Label(bal_info, text="AVAILABLE DIGITAL WALLET BALANCE", font=Theme.FONT_BADGE, bg=Theme.BG_CARD, fg=Theme.TEXT_SECONDARY).pack(anchor=tk.W)
        self.lbl_wallet_bal = tk.Label(bal_info, text="$0.0000", font=(Theme.FONT_FAMILY, 24, "bold"), bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_wallet_bal.pack(anchor=tk.W, pady=(4, 0))

        self.lbl_wallet_meta = tk.Label(bal_info, text="Wallet ID: Loading...", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_DIM)
        self.lbl_wallet_meta.pack(anchor=tk.W)

        self.lbl_wallet_status = tk.Label(
            top_row,
            text=" ACTIVE ",
            font=Theme.FONT_BADGE,
            bg=Theme.SUCCESS_BG,
            fg=Theme.SUCCESS,
            padx=10,
            pady=4,
            highlightthickness=1,
            highlightbackground=Theme.SUCCESS
        )
        self.lbl_wallet_status.pack(side=tk.RIGHT)

        # 2. Tabbed Actions Notebook (Top-Up, P2P Transfer, Cash-Out)
        action_card = self.create_card(self.content_container, padding=20)
        action_card.pack(fill=tk.BOTH, expand=True)

        self.lbl_feedback = tk.Label(action_card, text="", font=Theme.FONT_BODY, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_feedback.pack(anchor=tk.W, pady=(0, 10))

        notebook = ttk.Notebook(action_card)
        notebook.pack(fill=tk.BOTH, expand=True)

        # Tab 1: Top-Up Wallet
        tab_topup = tk.Frame(notebook, bg=Theme.BG_CARD, padx=16, pady=16)
        notebook.add(tab_topup, text=" ⚡ Instant Top-Up ")
        self.build_topup_tab(tab_topup)

        # Tab 2: P2P Wallet Transfer
        tab_p2p = tk.Frame(notebook, bg=Theme.BG_CARD, padx=16, pady=16)
        notebook.add(tab_p2p, text=" 👥 Peer-to-Peer Transfer ")
        self.build_p2p_tab(tab_p2p)

        # Tab 3: Cash-Out to Bank
        tab_cashout = tk.Frame(notebook, bg=Theme.BG_CARD, padx=16, pady=16)
        notebook.add(tab_cashout, text=" 🏦 Cash-Out to Bank ")
        self.build_cashout_tab(tab_cashout)

    def build_topup_tab(self, parent: tk.Widget):
        tk.Label(parent, text="Fund Digital Wallet from Bank Account", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        tk.Label(parent, text="Funds are transferred atomically from your primary bank account into your wallet.", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_SECONDARY).pack(anchor=tk.W, pady=(0, 16))

        # Funding Bank Account
        tk.Label(parent, text="Funding Bank Account:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.topup_acc_var = tk.StringVar()
        self.cb_topup_acc = ttk.Combobox(parent, textvariable=self.topup_acc_var, state="readonly", font=Theme.FONT_BODY)
        self.cb_topup_acc.pack(fill=tk.X, pady=(0, 12))

        # Amount
        tk.Label(parent, text="Top-Up Amount ($ USD):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.ent_topup_amt = tk.Entry(parent, font=Theme.FONT_TITLE, bg=Theme.BG_INPUT, fg=Theme.ACCENT_PRIMARY, relief=tk.FLAT, insertbackground=Theme.TEXT_PRIMARY)
        self.ent_topup_amt.pack(fill=tk.X, ipady=6, pady=(0, 16))
        self.ent_topup_amt.insert(0, "50.0000")

        btn = tk.Button(
            parent,
            text="⚡ Execute Instant Top-Up",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.ACCENT_PRIMARY,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=16,
            pady=8,
            cursor="hand2",
            command=self.execute_topup
        )
        btn.pack(anchor=tk.W)

    def build_p2p_tab(self, parent: tk.Widget):
        tk.Label(parent, text="Instant Peer-to-Peer Wallet Transfer", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        tk.Label(parent, text="Send funds to another customer's wallet instantly with zero transaction fees.", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_SECONDARY).pack(anchor=tk.W, pady=(0, 16))

        # Recipient Wallet ID
        tk.Label(parent, text="Recipient Digital Wallet ID:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.ent_p2p_target = tk.Entry(parent, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, relief=tk.FLAT, insertbackground=Theme.TEXT_PRIMARY)
        self.ent_p2p_target.pack(fill=tk.X, ipady=6, pady=(0, 12))
        self.ent_p2p_target.insert(0, "WLT-BOB-01")

        # Amount
        tk.Label(parent, text="Transfer Amount ($ USD):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.ent_p2p_amt = tk.Entry(parent, font=Theme.FONT_TITLE, bg=Theme.BG_INPUT, fg=Theme.ACCENT_PRIMARY, relief=tk.FLAT, insertbackground=Theme.TEXT_PRIMARY)
        self.ent_p2p_amt.pack(fill=tk.X, ipady=6, pady=(0, 16))
        self.ent_p2p_amt.insert(0, "25.0000")

        btn = tk.Button(
            parent,
            text="👥 Send Instant P2P Payment",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.PURPLE,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=16,
            pady=8,
            cursor="hand2",
            command=self.execute_p2p
        )
        btn.pack(anchor=tk.W)

    def build_cashout_tab(self, parent: tk.Widget):
        tk.Label(parent, text="Withdraw Funds to Linked Bank Account", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        tk.Label(parent, text="Move balance from your wallet back to your checking or savings account.", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_SECONDARY).pack(anchor=tk.W, pady=(0, 16))

        # Destination Bank Account
        tk.Label(parent, text="Destination Bank Account:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.cashout_acc_var = tk.StringVar()
        self.cb_cashout_acc = ttk.Combobox(parent, textvariable=self.cashout_acc_var, state="readonly", font=Theme.FONT_BODY)
        self.cb_cashout_acc.pack(fill=tk.X, pady=(0, 12))

        # Amount
        tk.Label(parent, text="Cash-Out Amount ($ USD):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.ent_cashout_amt = tk.Entry(parent, font=Theme.FONT_TITLE, bg=Theme.BG_INPUT, fg=Theme.ACCENT_PRIMARY, relief=tk.FLAT, insertbackground=Theme.TEXT_PRIMARY)
        self.ent_cashout_amt.pack(fill=tk.X, ipady=6, pady=(0, 16))
        self.ent_cashout_amt.insert(0, "20.0000")

        btn = tk.Button(
            parent,
            text="🏦 Withdraw to Bank Account",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.SUCCESS,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=16,
            pady=8,
            cursor="hand2",
            command=self.execute_cashout
        )
        btn.pack(anchor=tk.W)

    def load_wallet_data(self):
        """Fetches the user's wallet record and updates display."""
        try:
            wlt = self.controller.get_wallet(self.session)
            self.current_wallet = wlt
            if wlt:
                bal = wlt["balance"]
                wid = wlt["wallet_id"]
                st = wlt.get("status") or "ACTIVE"
                self.lbl_wallet_bal.config(text=f"${bal:,.4f}")
                self.lbl_wallet_meta.config(text=f"Wallet ID: {wid} • Owner: {self.session.username}")
                if st == "ACTIVE":
                    self.lbl_wallet_status.config(text=" ● ACTIVE ", bg=Theme.SUCCESS_BG, fg=Theme.SUCCESS)
                else:
                    self.lbl_wallet_status.config(text=" ❄️ FROZEN ", bg=Theme.DANGER_BG, fg=Theme.DANGER)
            else:
                self.lbl_wallet_bal.config(text="$0.0000")
                self.lbl_wallet_meta.config(text="No active digital wallet found.")
        except Exception as e:
            self.lbl_feedback.config(text=f"Error loading wallet: {e}", fg=Theme.DANGER)

    def load_bank_accounts(self):
        """Loads user accounts for funding and cash-out dropdowns."""
        try:
            accounts = self.controller.get_accounts(self.session)
            self.user_accounts = accounts
            vals = [f"{a['account_id']} ({a['account_type']} - ${a['balance']:,.2f})" for a in accounts if a.get("status") == "ACTIVE"]
            self.cb_topup_acc["values"] = vals
            self.cb_cashout_acc["values"] = vals
            if vals:
                self.cb_topup_acc.current(0)
                self.cb_cashout_acc.current(0)
        except Exception as e:
            pass

    def _get_selected_account_id(self, combobox_val: str) -> Optional[str]:
        if not combobox_val:
            return None
        return combobox_val.split()[0].strip()

    def execute_topup(self):
        acc_str = self.topup_acc_var.get()
        aid = self._get_selected_account_id(acc_str)
        if not aid:
            messagebox.showwarning("Account Required", "Please select a funding bank account.")
            return

        amt_str = self.ent_topup_amt.get().strip()
        try:
            amt = Decimal(amt_str)
            res = self.controller.top_up_wallet(self.session, bank_account_id=aid, amount=amt)
            self.lbl_feedback.config(
                text=f"✓ Wallet topped up by ${amt:,.4f}! (TX: {res['transaction_id']})",
                fg=Theme.SUCCESS
            )
            self.load_wallet_data()
            self.load_bank_accounts()
        except Exception as e:
            self.lbl_feedback.config(text=f"Top-up failed: {e}", fg=Theme.DANGER)

    def execute_p2p(self):
        target_wid = self.ent_p2p_target.get().strip()
        amt_str = self.ent_p2p_amt.get().strip()
        if not target_wid:
            messagebox.showwarning("Recipient Required", "Please enter recipient wallet ID.")
            return

        try:
            amt = Decimal(amt_str)
            res = self.controller.peer_transfer_wallet(self.session, recipient_wallet_id=target_wid, amount=amt)
            self.lbl_feedback.config(
                text=f"✓ Sent ${amt:,.4f} to wallet '{target_wid}'! (TX: {res['transaction_id']})",
                fg=Theme.SUCCESS
            )
            self.load_wallet_data()
        except Exception as e:
            self.lbl_feedback.config(text=f"Transfer failed: {e}", fg=Theme.DANGER)

    def execute_cashout(self):
        acc_str = self.cashout_acc_var.get()
        aid = self._get_selected_account_id(acc_str)
        if not aid:
            messagebox.showwarning("Account Required", "Please select a destination bank account.")
            return

        amt_str = self.ent_cashout_amt.get().strip()
        try:
            amt = Decimal(amt_str)
            res = self.controller.cash_out_wallet(self.session, bank_account_id=aid, amount=amt)
            self.lbl_feedback.config(
                text=f"✓ Withdrew ${amt:,.4f} to bank account '{aid}'! (TX: {res['transaction_id']})",
                fg=Theme.SUCCESS
            )
            self.load_wallet_data()
            self.load_bank_accounts()
        except Exception as e:
            self.lbl_feedback.config(text=f"Cash-out failed: {e}", fg=Theme.DANGER)
