"""
Cards Management View
PCI-DSS Compliant Virtual & Physical Card Controls:
- Masked PAN display only (last 4 digits).
- Zero PAN, CVV, or PIN exposure.
- Real-time card freeze / unfreeze toggle.
- Daily ATM and POS limit configuration.
"""

import tkinter as tk
from tkinter import ttk, messagebox
from typing import Optional, Callable
from decimal import Decimal

from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.controllers.customer_controller import CustomerController

class CardsView(BaseView):
    def __init__(self, parent, session: SessionData, **kwargs):
        super().__init__(
            parent,
            title="Debit & Credit Cards Management",
            subtitle="PCI-DSS compliant card tokenization, masked PAN display, and instant freeze toggles",
            icon="🪪",
            **kwargs
        )
        self.session = session
        self.controller = CustomerController()
        self.cards_data = []

        self.build_ui()
        self.load_cards()

    def build_ui(self):
        container = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        container.pack(fill=tk.BOTH, expand=True)

        left_col = tk.Frame(container, bg=Theme.BG_MAIN)
        left_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 16))

        right_col = tk.Frame(container, bg=Theme.BG_MAIN, width=380)
        right_col.pack(side=tk.RIGHT, fill=tk.BOTH, expand=False)

        # -------------------------------------------------------------
        # Left Column: Virtual Card Widget & Limit Indicators
        # -------------------------------------------------------------
        # 1. Virtual Card Visualizer
        self.card_widget = self.create_card(left_col, padding=24)
        self.card_widget.pack(fill=tk.X, pady=(0, 16))

        # Card header (Bank name + Network)
        top_row = tk.Frame(self.card_widget, bg=Theme.BG_CARD)
        top_row.pack(fill=tk.X, pady=(0, 16))

        tk.Label(
            top_row,
            text="🏦 TRUSTBANK PLATINUM",
            font=Theme.FONT_SUBTITLE,
            bg=Theme.BG_CARD,
            fg=Theme.ACCENT_PRIMARY
        ).pack(side=tk.LEFT)

        self.lbl_network = tk.Label(
            top_row,
            text="VISA",
            font=Theme.FONT_TITLE,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_PRIMARY
        )
        self.lbl_network.pack(side=tk.RIGHT)

        # Card Chip Icon & Contactless Symbol
        chip_row = tk.Frame(self.card_widget, bg=Theme.BG_CARD)
        chip_row.pack(fill=tk.X, pady=(0, 16))

        tk.Label(
            chip_row,
            text="💳 [CHIP]  📶",
            font=(Theme.FONT_FAMILY, 14),
            bg=Theme.BG_CARD,
            fg=Theme.WARNING
        ).pack(side=tk.LEFT)

        # Masked PAN Display
        self.lbl_masked_pan = tk.Label(
            self.card_widget,
            text="•••• •••• •••• ••••",
            font=(Theme.FONT_FAMILY_MONO, 20, "bold"),
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_PRIMARY
        )
        self.lbl_masked_pan.pack(anchor=tk.W, pady=(0, 16))

        # Card Footer: Expiry + Status Pill
        footer_row = tk.Frame(self.card_widget, bg=Theme.BG_CARD)
        footer_row.pack(fill=tk.X)

        expiry_box = tk.Frame(footer_row, bg=Theme.BG_CARD)
        expiry_box.pack(side=tk.LEFT)

        tk.Label(expiry_box, text="VALID THRU", font=Theme.FONT_BADGE, bg=Theme.BG_CARD, fg=Theme.TEXT_DIM).pack(anchor=tk.W)
        self.lbl_expiry = tk.Label(expiry_box, text="MM/YY", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY)
        self.lbl_expiry.pack(anchor=tk.W)

        self.lbl_card_status_badge = tk.Label(
            footer_row,
            text=" ACTIVE ",
            font=Theme.FONT_BADGE,
            bg=Theme.SUCCESS_BG,
            fg=Theme.SUCCESS,
            padx=10,
            pady=4,
            highlightthickness=1,
            highlightbackground=Theme.SUCCESS
        )
        self.lbl_card_status_badge.pack(side=tk.RIGHT)

        # 2. Daily Spend Limits Card
        card_limits = self.create_card(left_col, padding=20)
        card_limits.pack(fill=tk.X)

        tk.Label(
            card_limits,
            text="Daily Spend & Withdrawal Limits",
            font=Theme.FONT_TITLE,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_PRIMARY
        ).pack(anchor=tk.W, pady=(0, 4))

        tk.Label(
            card_limits,
            text="Advisory spending preferences. (Note: Advisory preferences; not enforced backend security controls).",
            font=Theme.FONT_SMALL,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_SECONDARY
        ).pack(anchor=tk.W, pady=(0, 14))

        limits_row = tk.Frame(card_limits, bg=Theme.BG_CARD)
        limits_row.pack(fill=tk.X, pady=(0, 10))

        # ATM Limit Pill
        atm_box = tk.Frame(limits_row, bg=Theme.BG_CARD_ALT, padx=14, pady=10, highlightthickness=1, highlightbackground=Theme.BORDER_COLOR)
        atm_box.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 8))
        tk.Label(atm_box, text="DAILY ATM LIMIT", font=Theme.FONT_BADGE, bg=Theme.BG_CARD_ALT, fg=Theme.TEXT_DIM).pack(anchor=tk.W)
        self.lbl_atm_limit = tk.Label(atm_box, text="$1,000.0000", font=Theme.FONT_TITLE, bg=Theme.BG_CARD_ALT, fg=Theme.ACCENT_PRIMARY)
        self.lbl_atm_limit.pack(anchor=tk.W, pady=(2, 0))

        # POS Limit Pill
        pos_box = tk.Frame(limits_row, bg=Theme.BG_CARD_ALT, padx=14, pady=10, highlightthickness=1, highlightbackground=Theme.BORDER_COLOR)
        pos_box.pack(side=tk.LEFT, fill=tk.X, expand=True)
        tk.Label(pos_box, text="DAILY POS / E-COMMERCE", font=Theme.FONT_BADGE, bg=Theme.BG_CARD_ALT, fg=Theme.TEXT_DIM).pack(anchor=tk.W)
        self.lbl_pos_limit = tk.Label(pos_box, text="$5,000.0000", font=Theme.FONT_TITLE, bg=Theme.BG_CARD_ALT, fg=Theme.SUCCESS)
        self.lbl_pos_limit.pack(anchor=tk.W, pady=(2, 0))

        # -------------------------------------------------------------
        # Right Column: Card Directory & Controls
        # -------------------------------------------------------------
        card_dir = self.create_card(right_col, padding=20)
        card_dir.pack(fill=tk.BOTH, expand=True)

        tk.Label(
            card_dir,
            text="Linked Cards Directory",
            font=Theme.FONT_TITLE,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_PRIMARY
        ).pack(anchor=tk.W, pady=(0, 4))

        self.lbl_action_status = tk.Label(card_dir, text="", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_action_status.pack(anchor=tk.W, pady=(0, 8))

        # Card Selector Dropdown
        tk.Label(card_dir, text="Active Card Selection:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(4, 2))
        self.card_selector_var = tk.StringVar()
        self.cb_card = ttk.Combobox(card_dir, textvariable=self.card_selector_var, state="readonly", font=Theme.FONT_BODY)
        self.cb_card.pack(fill=tk.X, pady=(0, 16))
        self.cb_card.bind("<<ComboboxSelected>>", self.on_card_selected)

        # Freeze / Unfreeze Action Buttons
        self.btn_freeze_card = tk.Button(
            card_dir,
            text="❄️ Instant Freeze Card",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.DANGER_BG,
            fg=Theme.DANGER,
            activebackground=Theme.DANGER,
            activeforeground=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=14,
            pady=8,
            cursor="hand2",
            command=lambda: self.toggle_card_freeze(freeze=True)
        )
        self.btn_freeze_card.pack(fill=tk.X, pady=(0, 8))

        self.btn_unfreeze_card = tk.Button(
            card_dir,
            text="☀️ Reactivate / Unfreeze",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.SUCCESS_BG,
            fg=Theme.SUCCESS,
            activebackground=Theme.SUCCESS,
            activeforeground=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=14,
            pady=8,
            cursor="hand2",
            command=lambda: self.toggle_card_freeze(freeze=False)
        )
        self.btn_unfreeze_card.pack(fill=tk.X, pady=(0, 20))

        # PCI Security Shield Note
        sec_box = tk.Frame(card_dir, bg=Theme.BG_CARD_ALT, padx=14, pady=12, highlightthickness=1, highlightbackground=Theme.BORDER_COLOR)
        sec_box.pack(fill=tk.X)

        tk.Label(sec_box, text="🛡️ PCI-DSS Compliance Shield", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD_ALT, fg=Theme.ACCENT_PRIMARY).pack(anchor=tk.W)
        tk.Label(
            sec_box,
            text="Full 16-digit primary account numbers (PAN), CVVs, and magnetic-stripe PINs are never decrypted or exposed in customer interfaces.",
            font=Theme.FONT_SMALL,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.TEXT_SECONDARY,
            wraplength=320,
            justify=tk.LEFT
        ).pack(anchor=tk.W, pady=(4, 0))

    def load_cards(self):
        """Loads cards for the authenticated user and refreshes the display."""
        try:
            cards = self.controller.get_cards(self.session)
            self.cards_data = cards

            if not cards:
                self.lbl_action_status.config(text="No cards linked to this account.", fg=Theme.TEXT_DIM)
                return

            combo_values = [f"{c['card_id']} ({c.get('card_network', 'CARD')} •••• {c.get('card_last4', '0000')})" for c in cards]
            self.cb_card["values"] = combo_values
            if combo_values:
                self.cb_card.current(0)
                self.render_selected_card(cards[0])
        except Exception as e:
            self.lbl_action_status.config(text=f"Error loading cards: {e}", fg=Theme.DANGER)

    def on_card_selected(self, event=None):
        idx = self.cb_card.current()
        if idx >= 0 and idx < len(self.cards_data):
            self.render_selected_card(self.cards_data[idx])

    def render_selected_card(self, card_dict: dict):
        """Updates virtual card widget with details from selected card."""
        network = card_dict.get("card_network") or "VISA"
        last4 = card_dict.get("card_last4") or "0000"
        status = card_dict.get("status") or "ACTIVE"
        exp = str(card_dict.get("expiry_date") or "12/28")

        self.lbl_network.config(text=network.upper())
        self.lbl_masked_pan.config(text=f"•••• •••• •••• {last4}")
        self.lbl_expiry.config(text=exp)

        if status == "ACTIVE":
            self.lbl_card_status_badge.config(
                text=" ● ACTIVE ",
                bg=Theme.SUCCESS_BG,
                fg=Theme.SUCCESS,
                highlightbackground=Theme.SUCCESS
            )
        else:
            self.lbl_card_status_badge.config(
                text=" ❄️ FROZEN ",
                bg=Theme.DANGER_BG,
                fg=Theme.DANGER,
                highlightbackground=Theme.DANGER
            )

        atm_lim = card_dict.get("daily_atm_limit", Decimal("1000.0000"))
        pos_lim = card_dict.get("daily_pos_limit", Decimal("5000.0000"))
        self.lbl_atm_limit.config(text=f"${atm_lim:,.4f}")
        self.lbl_pos_limit.config(text=f"${pos_lim:,.4f}")

    def toggle_card_freeze(self, freeze: bool):
        """Freezes or unfreezes selected card."""
        idx = self.cb_card.current()
        if idx < 0 or idx >= len(self.cards_data):
            messagebox.showwarning("Selection Required", "Please select a card first.")
            return

        card = self.cards_data[idx]
        cid = card["card_id"]
        action_name = "freeze" if freeze else "reactivate"

        if not messagebox.askyesno("Confirm Card Action", f"Are you sure you want to {action_name} card '{cid}'?"):
            return

        try:
            res = self.controller.toggle_card_freeze(self.session, card_id=cid, freeze=freeze)
            verb = "FROZEN" if freeze else "ACTIVE"
            self.lbl_action_status.config(text=f"✓ Card '{cid}' is now {verb}.", fg=Theme.SUCCESS)
            self.load_cards()
        except Exception as e:
            self.lbl_action_status.config(text=f"Error: {e}", fg=Theme.DANGER)
