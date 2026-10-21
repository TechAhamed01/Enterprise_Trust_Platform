"""
Transfer View Component
Integrates with AccountController for internal bank transfers, balance updates, and audit receipts.
"""

import tkinter as tk
from tkinter import ttk, messagebox
from decimal import Decimal, InvalidOperation
from typing import Optional, Callable
from psycopg2.extras import RealDictCursor

from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.controllers.account_controller import AccountController
from app.db.connection import DatabaseAdapter

class TransferView(BaseView):
    def __init__(self, parent, session: SessionData, on_transfer_success: Optional[Callable[[], None]] = None, **kwargs):
        super().__init__(
            parent,
            title="Internal Transfer & Payments Engine",
            subtitle="Secure peer-to-peer ledger transfers with cryptographic audit logging",
            icon="💸",
            **kwargs
        )
        self.session = session
        self.controller = AccountController()
        self.db = DatabaseAdapter()
        self.on_transfer_success = on_transfer_success

        self.user_accounts = []
        self.target_accounts = []
        self.build_transfer_form()
        self.load_accounts()

    def build_transfer_form(self):
        # Two-column layout
        container = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        container.pack(fill=tk.BOTH, expand=True)

        left_col = tk.Frame(container, bg=Theme.BG_MAIN)
        left_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 16))

        right_col = tk.Frame(container, bg=Theme.BG_MAIN, width=320)
        right_col.pack(side=tk.RIGHT, fill=tk.BOTH, expand=False)

        # Form Card (Left)
        form_card = self.create_card(left_col, padding=24)
        form_card.pack(fill=tk.BOTH, expand=True)

        tk.Label(form_card, text="Execute P2P Bank Transfer", font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        tk.Label(form_card, text="Funds are atomically debited from your selected account and credited instantly.", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_SECONDARY).pack(anchor=tk.W, pady=(0, 20))

        # Status Banner
        self.status_frame = tk.Frame(form_card, bg=Theme.BG_CARD)
        self.status_frame.pack(fill=tk.X, pady=(0, 12))
        self.lbl_status = tk.Label(self.status_frame, text="", font=Theme.FONT_BODY, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY)
        self.lbl_status.pack(anchor=tk.W)

        # From Account Dropdown
        tk.Label(form_card, text="Source Account (Debit):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(4, 2))
        self.from_acc_var = tk.StringVar()
        self.cb_from = ttk.Combobox(form_card, textvariable=self.from_acc_var, state="readonly", font=Theme.FONT_BODY)
        self.cb_from.pack(fill=tk.X, pady=(0, 12))
        self.cb_from.bind("<<ComboboxSelected>>", self.on_from_acc_selected)

        self.lbl_from_bal = tk.Label(form_card, text="Available Balance: $0.00", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_from_bal.pack(anchor=tk.W, pady=(0, 14))

        # Target Account Dropdown
        tk.Label(form_card, text="Destination Account (Credit):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(4, 2))
        self.to_acc_var = tk.StringVar()
        self.cb_to = ttk.Combobox(form_card, textvariable=self.to_acc_var, font=Theme.FONT_BODY)
        self.cb_to.pack(fill=tk.X, pady=(0, 16))

        # Amount Entry
        tk.Label(form_card, text="Transfer Amount ($ USD):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(4, 2))
        self.ent_amount = tk.Entry(
            form_card,
            font=Theme.FONT_TITLE,
            bg=Theme.BG_INPUT,
            fg=Theme.ACCENT_PRIMARY,
            insertbackground=Theme.TEXT_PRIMARY,
            relief=tk.FLAT,
            highlightthickness=1,
            highlightbackground=Theme.BORDER_COLOR
        )
        self.ent_amount.pack(fill=tk.X, ipady=8, pady=(0, 20))
        self.ent_amount.insert(0, "100.00")

        # Action Button
        btn_exec = tk.Button(
            form_card,
            text="🔒 Confirm & Execute Transfer",
            command=self.execute_transfer,
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.ACCENT_PRIMARY,
            fg=Theme.TEXT_INVERSE,
            activebackground=Theme.ACCENT_HOVER,
            activeforeground=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            cursor="hand2",
            pady=10
        )
        btn_exec.pack(fill=tk.X, pady=(4, 8))

        # Side Info Card (Right)
        info_card = self.create_card(right_col, padding=20)
        info_card.pack(fill=tk.BOTH, expand=True)

        tk.Label(info_card, text="🛡️ Security & Integrity", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 10))
        
        bullets = [
            "Row-level database locks prevent concurrent race condition exploits.",
            "Cryptographic ECDSA proofs are submitted to System A Trust Gateway.",
            "Immutable audit log generated in PostgreSQL audit_logs.",
            "Least-privilege restrictions prevent record tampering."
        ]
        for b in bullets:
            row = tk.Frame(info_card, bg=Theme.BG_CARD)
            row.pack(anchor=tk.W, pady=4)
            tk.Label(row, text="✓", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.SUCCESS).pack(side=tk.LEFT, padx=(0, 6))
            tk.Label(row, text=b, font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_SECONDARY, wraplength=260, justify=tk.LEFT).pack(side=tk.LEFT)

    def load_accounts(self):
        try:
            with self.db.get_connection() as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    # Load user's own accounts
                    cur.execute("""
                        SELECT account_id, account_type, balance
                        FROM bank_accounts
                        WHERE user_id = %s
                        ORDER BY account_id;
                    """, (self.session.user_id,))
                    self.user_accounts = cur.fetchall()

                    # Load target accounts (other bank accounts or beneficiaries)
                    cur.execute("""
                        SELECT a.account_id, a.account_type, u.username
                        FROM bank_accounts a
                        JOIN users u ON a.user_id = u.user_id
                        WHERE a.user_id != %s
                        ORDER BY a.account_id;
                    """, (self.session.user_id,))
                    self.target_accounts = cur.fetchall()

            from_choices = [f"{a['account_id']} - {a['account_type']} (${float(a['balance']):,.2f})" for a in self.user_accounts]
            self.cb_from['values'] = from_choices
            if from_choices:
                self.cb_from.current(0)
                self.on_from_acc_selected()

            to_choices = [f"{a['account_id']} - {a['username']} ({a['account_type']})" for a in self.target_accounts]
            self.cb_to['values'] = to_choices
            if to_choices:
                self.cb_to.current(0)
        except Exception as e:
            self.lbl_status.config(text=f"Error loading accounts: {e}", fg=Theme.DANGER)

    def on_from_acc_selected(self, event=None):
        idx = self.cb_from.current()
        if idx >= 0 and idx < len(self.user_accounts):
            bal = float(self.user_accounts[idx]['balance'])
            self.lbl_from_bal.config(text=f"Available Balance: ${bal:,.2f}")

    def execute_transfer(self):
        from_idx = self.cb_from.current()
        to_idx = self.cb_to.current()

        if from_idx < 0:
            messagebox.showerror("Validation Error", "Please select a source account.")
            return

        from_acc_id = self.user_accounts[from_idx]['account_id']

        # Determine target account id
        to_raw = self.to_acc_var.get().strip()
        if to_idx >= 0 and to_idx < len(self.target_accounts):
            to_acc_id = self.target_accounts[to_idx]['account_id']
        elif to_raw:
            to_acc_id = to_raw.split(" ")[0].strip()
        else:
            messagebox.showerror("Validation Error", "Please specify a destination account.")
            return

        if from_acc_id == to_acc_id:
            messagebox.showerror("Validation Error", "Source and destination accounts must be distinct.")
            return

        try:
            amount_str = self.ent_amount.get().strip()
            amount = Decimal(amount_str)
            if not amount.is_finite():
                raise ValueError("Amount must be a finite number.")
            if amount <= Decimal('0'):
                raise ValueError("Amount must be greater than zero.")
        except (ValueError, InvalidOperation) as e:
            messagebox.showerror("Invalid Amount", str(e))
            return

        try:
            tx_id = self.controller.transfer_funds(from_acc_id, to_acc_id, amount, session=self.session)
            self.lbl_status.config(
                text=f"✅ Transfer of ${amount:,.2f} completed! Reference ID: {tx_id}",
                fg=Theme.SUCCESS
            )
            self.load_accounts()
            if self.on_transfer_success:
                self.on_transfer_success()
            messagebox.showinfo(
                "Transfer Successful",
                f"Transfer completed successfully!\n\nFrom: {from_acc_id}\nTo: {to_acc_id}\nAmount: ${amount:,.2f}\nTransaction ID: {tx_id}"
            )
        except Exception as e:
            self.lbl_status.config(text=f"❌ Transfer Failed: {e}", fg=Theme.DANGER)
            messagebox.showerror("Transfer Failed", str(e))
