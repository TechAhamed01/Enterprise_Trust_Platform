"""
Wealth, Mutual Funds & SIP Schedules View (Phase 15-C)
Provides wealth and investment management:
- Portfolio valuation using demo NAV feeds.
- Fund purchase (buy units) and redemption (sell units).
- Systematic Investment Plans (SIP) setup and pause/resume controls.
"""

import tkinter as tk
from tkinter import ttk, messagebox
from typing import Optional, Callable
from decimal import Decimal, InvalidOperation

from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.controllers.customer_controller import CustomerController, DEMO_MARKET_FUNDS

class InvestmentsView(BaseView):
    def __init__(self, parent, session: SessionData, **kwargs):
        super().__init__(
            parent,
            title="Wealth, Mutual Funds & SIP Schedules",
            subtitle="Live portfolio valuation, demo NAV asset allocation, and recurring SIP mandates",
            icon="📈",
            **kwargs
        )
        self.session = session
        self.controller = CustomerController()
        self.holdings_data = []
        self.sips_data = []
        self.user_accounts = []

        self.build_ui()
        self.load_investments()
        self.load_sips()
        self.load_bank_accounts()

    def build_ui(self):
        # 1. Metric Stat Pills Row
        self.pills_frame = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        self.pills_frame.pack(fill=tk.X, pady=(0, 16))

        self.card_val = self.create_stat_pill(self.pills_frame, "Portfolio Net Value", "$0.0000", Theme.SUCCESS)
        self.card_val.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))

        self.card_pos = self.create_stat_pill(self.pills_frame, "Active Fund Holdings", "0", Theme.ACCENT_PRIMARY)
        self.card_pos.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))

        self.card_sips = self.create_stat_pill(self.pills_frame, "Recurring SIP Mandates", "0", Theme.PURPLE)
        self.card_sips.pack(side=tk.LEFT, fill=tk.X, expand=True)

        # 2. Main Two-Column Container
        container = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        container.pack(fill=tk.BOTH, expand=True)

        left_col = tk.Frame(container, bg=Theme.BG_MAIN)
        left_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 16))

        right_col = tk.Frame(container, bg=Theme.BG_MAIN, width=380)
        right_col.pack(side=tk.RIGHT, fill=tk.BOTH, expand=False)

        # -------------------------------------------------------------
        # Left Column: Holdings Table & SIP Mandates Table
        # -------------------------------------------------------------
        # Holdings Card
        card_holdings = self.create_card(left_col, padding=16)
        card_holdings.pack(fill=tk.BOTH, expand=True, pady=(0, 16))

        top_h = tk.Frame(card_holdings, bg=Theme.BG_CARD)
        top_h.pack(fill=tk.X, pady=(0, 8))
        tk.Label(top_h, text="Mutual Fund Holdings (Live Demo Valuation)", font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT)

        self.lbl_holdings_status = tk.Label(card_holdings, text="", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_holdings_status.pack(anchor=tk.W, pady=(0, 6))

        tbl_h_frame = tk.Frame(card_holdings, bg=Theme.BG_CARD)
        tbl_h_frame.pack(fill=tk.BOTH, expand=True)

        cols_h = ("id", "fund", "units", "nav", "value", "status")
        self.tree_holdings = ttk.Treeview(tbl_h_frame, columns=cols_h, show="headings", height=5)
        self.tree_holdings.heading("id", text="Holding ID")
        self.tree_holdings.heading("fund", text="Fund Scheme")
        self.tree_holdings.heading("units", text="Units Held")
        self.tree_holdings.heading("nav", text="Demo NAV ($)")
        self.tree_holdings.heading("value", text="Market Value ($)")
        self.tree_holdings.heading("status", text="Status")

        self.tree_holdings.column("id", width=100, anchor=tk.W)
        self.tree_holdings.column("fund", width=160, anchor=tk.W)
        self.tree_holdings.column("units", width=90, anchor=tk.E)
        self.tree_holdings.column("nav", width=90, anchor=tk.E)
        self.tree_holdings.column("value", width=110, anchor=tk.E)
        self.tree_holdings.column("status", width=80, anchor=tk.CENTER)
        self.tree_holdings.pack(fill=tk.BOTH, expand=True)

        # SIP Mandates Card
        card_sips = self.create_card(left_col, padding=16)
        card_sips.pack(fill=tk.BOTH, expand=True)

        top_s = tk.Frame(card_sips, bg=Theme.BG_CARD)
        top_s.pack(fill=tk.X, pady=(0, 8))
        tk.Label(top_s, text="Systematic Investment Plans (SIP)", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT)

        btn_toggle_sip = tk.Button(
            top_s,
            text="⏸ Pause / Resume Selected",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.TEXT_PRIMARY,
            relief=tk.FLAT,
            padx=10,
            pady=4,
            cursor="hand2",
            command=self.toggle_selected_sip
        )
        btn_toggle_sip.pack(side=tk.RIGHT)

        tbl_s_frame = tk.Frame(card_sips, bg=Theme.BG_CARD)
        tbl_s_frame.pack(fill=tk.BOTH, expand=True)

        cols_s = ("sip_id", "fund", "amount", "frequency", "due_date", "status")
        self.tree_sips = ttk.Treeview(tbl_s_frame, columns=cols_s, show="headings", height=4)
        self.tree_sips.heading("sip_id", text="SIP Mandate")
        self.tree_sips.heading("fund", text="Fund Scheme")
        self.tree_sips.heading("amount", text="Installment ($)")
        self.tree_sips.heading("frequency", text="Cadence")
        self.tree_sips.heading("due_date", text="Next Due Date")
        self.tree_sips.heading("status", text="Mandate Status")

        self.tree_sips.column("sip_id", width=100, anchor=tk.W)
        self.tree_sips.column("fund", width=140, anchor=tk.W)
        self.tree_sips.column("amount", width=100, anchor=tk.E)
        self.tree_sips.column("frequency", width=80, anchor=tk.CENTER)
        self.tree_sips.column("due_date", width=95, anchor=tk.CENTER)
        self.tree_sips.column("status", width=80, anchor=tk.CENTER)
        self.tree_sips.pack(fill=tk.BOTH, expand=True)

        # -------------------------------------------------------------
        # Right Column: Buy / Sell Fund Form & SIP Setup Form
        # -------------------------------------------------------------
        card_ops = self.create_card(right_col, padding=20)
        card_ops.pack(fill=tk.BOTH, expand=True)

        nb = ttk.Notebook(card_ops)
        nb.pack(fill=tk.BOTH, expand=True)

        # Tab 1: Buy Mutual Fund
        tab_buy = tk.Frame(nb, bg=Theme.BG_CARD, padx=12, pady=12)
        nb.add(tab_buy, text=" 🛒 Buy Fund ")

        tk.Label(tab_buy, text="Select Scheme / ETF:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.buy_fund_var = tk.StringVar(value=list(DEMO_MARKET_FUNDS.keys())[0])
        self.cb_buy_fund = ttk.Combobox(tab_buy, textvariable=self.buy_fund_var, values=list(DEMO_MARKET_FUNDS.keys()), state="readonly", font=Theme.FONT_BODY)
        self.cb_buy_fund.pack(fill=tk.X, pady=(0, 10))

        tk.Label(tab_buy, text="Funding Bank Account:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.buy_acc_var = tk.StringVar()
        self.cb_buy_acc = ttk.Combobox(tab_buy, textvariable=self.buy_acc_var, state="readonly", font=Theme.FONT_BODY)
        self.cb_buy_acc.pack(fill=tk.X, pady=(0, 10))

        tk.Label(tab_buy, text="Investment Amount ($ USD):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.ent_buy_amt = tk.Entry(tab_buy, font=Theme.FONT_TITLE, bg=Theme.BG_INPUT, fg=Theme.ACCENT_PRIMARY, relief=tk.FLAT)
        self.ent_buy_amt.pack(fill=tk.X, ipady=6, pady=(0, 14))
        self.ent_buy_amt.insert(0, "500.00")

        btn_buy = tk.Button(
            tab_buy,
            text="🛒 Execute Purchase",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.ACCENT_PRIMARY,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=14,
            pady=6,
            cursor="hand2",
            command=self.execute_buy
        )
        btn_buy.pack(anchor=tk.W)

        # Tab 2: Redeem Units
        tab_redeem = tk.Frame(nb, bg=Theme.BG_CARD, padx=12, pady=12)
        nb.add(tab_redeem, text=" 💵 Redeem Units ")

        tk.Label(tab_redeem, text="Select Position to Redeem:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.redeem_inv_var = tk.StringVar()
        self.cb_redeem_inv = ttk.Combobox(tab_redeem, textvariable=self.redeem_inv_var, state="readonly", font=Theme.FONT_BODY)
        self.cb_redeem_inv.pack(fill=tk.X, pady=(0, 10))

        tk.Label(tab_redeem, text="Destination Bank Account:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.redeem_acc_var = tk.StringVar()
        self.cb_redeem_acc = ttk.Combobox(tab_redeem, textvariable=self.redeem_acc_var, state="readonly", font=Theme.FONT_BODY)
        self.cb_redeem_acc.pack(fill=tk.X, pady=(0, 10))

        tk.Label(tab_redeem, text="Units to Redeem:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.ent_redeem_units = tk.Entry(tab_redeem, font=Theme.FONT_TITLE, bg=Theme.BG_INPUT, fg=Theme.ACCENT_PRIMARY, relief=tk.FLAT)
        self.ent_redeem_units.pack(fill=tk.X, ipady=6, pady=(0, 14))
        self.ent_redeem_units.insert(0, "10.0000")

        btn_redeem = tk.Button(
            tab_redeem,
            text="💵 Redeem Units to Bank",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.SUCCESS,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=14,
            pady=6,
            cursor="hand2",
            command=self.execute_redeem
        )
        btn_redeem.pack(anchor=tk.W)

        # Tab 3: Setup SIP
        tab_sip_setup = tk.Frame(nb, bg=Theme.BG_CARD, padx=12, pady=12)
        nb.add(tab_sip_setup, text=" 📅 Start SIP ")

        tk.Label(tab_sip_setup, text="Target Investment Position:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.sip_inv_var = tk.StringVar()
        self.cb_sip_inv = ttk.Combobox(tab_sip_setup, textvariable=self.sip_inv_var, state="readonly", font=Theme.FONT_BODY)
        self.cb_sip_inv.pack(fill=tk.X, pady=(0, 10))

        tk.Label(tab_sip_setup, text="Monthly Installment ($ USD):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(2, 2))
        self.ent_sip_amt = tk.Entry(tab_sip_setup, font=Theme.FONT_TITLE, bg=Theme.BG_INPUT, fg=Theme.ACCENT_PRIMARY, relief=tk.FLAT)
        self.ent_sip_amt.pack(fill=tk.X, ipady=6, pady=(0, 14))
        self.ent_sip_amt.insert(0, "250.00")

        btn_sip = tk.Button(
            tab_sip_setup,
            text="📅 Activate Recurring Mandate",
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.PURPLE,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=14,
            pady=6,
            cursor="hand2",
            command=self.execute_setup_sip
        )
        btn_sip.pack(anchor=tk.W)

    def load_investments(self):
        """Loads customer holdings and recomputes portfolio valuation."""
        try:
            res = self.controller.get_investments(self.session)
            self.holdings_data = res["positions"]
            tot = res["total_portfolio_value"]

            # Update metrics
            for child in self.card_val.winfo_children():
                if isinstance(child, tk.Label) and child.cget("font") == Theme.FONT_TITLE:
                    child.config(text=f"${tot:,.4f}")

            for child in self.card_pos.winfo_children():
                if isinstance(child, tk.Label) and child.cget("font") == Theme.FONT_TITLE:
                    child.config(text=str(res["positions_count"]))

            for item in self.tree_holdings.get_children():
                self.tree_holdings.delete(item)

            inv_choices = []
            for h in self.holdings_data:
                st = h.get("status") or "ACTIVE"
                st_icon = "🟢 ACTIVE" if st == "ACTIVE" else "CLOSED"
                self.tree_holdings.insert("", tk.END, iid=h["investment_id"], values=(
                    h["investment_id"],
                    h["fund_name"],
                    f"{h['units']:.4f}",
                    f"${h['nav']:.4f}",
                    f"${h['current_value']:,.2f}",
                    st_icon
                ))
                if st == "ACTIVE":
                    inv_choices.append(f"{h['investment_id']} ({h['fund_name']})")

            self.cb_redeem_inv["values"] = inv_choices
            self.cb_sip_inv["values"] = inv_choices
            if inv_choices:
                self.cb_redeem_inv.current(0)
                self.cb_sip_inv.current(0)

            self.lbl_holdings_status.config(text=f"Portfolio value computed using real-time demo NAVs.", fg=Theme.TEXT_SECONDARY)
        except Exception as e:
            self.lbl_holdings_status.config(text=f"Error loading investments: {e}", fg=Theme.DANGER)

    def load_sips(self):
        """Loads active SIP mandates."""
        try:
            sips = self.controller.get_sips(self.session)
            self.sips_data = sips

            for child in self.card_sips.winfo_children():
                if isinstance(child, tk.Label) and child.cget("font") == Theme.FONT_TITLE:
                    child.config(text=str(len(sips)))

            for item in self.tree_sips.get_children():
                self.tree_sips.delete(item)

            for s in sips:
                st = s.get("status") or "ACTIVE"
                st_icon = "🟢 ACTIVE" if st == "ACTIVE" else "⏸ PAUSED"
                self.tree_sips.insert("", tk.END, iid=s["sip_id"], values=(
                    s["sip_id"],
                    s["fund_name"],
                    f"${s['installment_amount']:,.2f}",
                    s["frequency"],
                    str(s["next_due_date"]),
                    st_icon
                ))
        except Exception as e:
            pass

    def load_bank_accounts(self):
        try:
            accs = self.controller.get_accounts(self.session)
            self.user_accounts = accs
            vals = [a["account_id"] for a in accs if a.get("status") == "ACTIVE"]
            self.cb_buy_acc["values"] = vals
            self.cb_redeem_acc["values"] = vals
            if vals:
                self.cb_buy_acc.current(0)
                self.cb_redeem_acc.current(0)
        except Exception:
            pass

    def execute_buy(self):
        fname = self.buy_fund_var.get().strip()
        aid = self.buy_acc_var.get().strip()
        amt_str = self.ent_buy_amt.get().strip()

        if not aid:
            messagebox.showwarning("Account Required", "Please select a funding bank account.")
            return

        try:
            amt = Decimal(amt_str)
            res = self.controller.buy_investment(self.session, bank_account_id=aid, fund_name=fname, amount=amt)
            messagebox.showinfo("Purchase Complete", f"Successfully bought {res['units_purchased']:.4f} units of {fname}!\nTX ID: {res['transaction_id']}")
            self.load_investments()
        except Exception as e:
            messagebox.showerror("Purchase Failed", f"Error: {e}")

    def execute_redeem(self):
        inv_str = self.redeem_inv_var.get().strip()
        aid = self.redeem_acc_var.get().strip()
        units_str = self.ent_redeem_units.get().strip()

        if not inv_str or not aid:
            messagebox.showwarning("Selection Required", "Please select position and payout account.")
            return

        iid = inv_str.split()[0]
        try:
            units = Decimal(units_str)
            res = self.controller.redeem_investment(self.session, bank_account_id=aid, investment_id=iid, units_to_redeem=units)
            messagebox.showinfo("Redemption Complete", f"Redeemed {units} units for gross payout of ${res['gross_payout']:,.2f}!\nTX ID: {res['transaction_id']}")
            self.load_investments()
        except Exception as e:
            messagebox.showerror("Redemption Failed", f"Error: {e}")

    def execute_setup_sip(self):
        inv_str = self.sip_inv_var.get().strip()
        amt_str = self.ent_sip_amt.get().strip()

        if not inv_str:
            messagebox.showwarning("Selection Required", "Please select an investment position.")
            return

        iid = inv_str.split()[0]
        try:
            amt = Decimal(amt_str)
            res = self.controller.setup_sip(self.session, investment_id=iid, installment_amount=amt, frequency="MONTHLY")
            messagebox.showinfo("SIP Active", f"Monthly SIP mandate '{res['sip_id']}' activated for ${amt:,.2f}/month!")
            self.load_sips()
        except Exception as e:
            messagebox.showerror("SIP Setup Error", f"Error: {e}")

    def toggle_selected_sip(self):
        selected = self.tree_sips.selection()
        if not selected:
            messagebox.showwarning("Selection Required", "Please select a SIP mandate row.")
            return

        sid = selected[0]
        item = self.tree_sips.item(sid)
        curr_status = item["values"][5]
        pause = "ACTIVE" in curr_status

        try:
            self.controller.toggle_sip(self.session, sip_id=sid, pause=pause)
            self.load_sips()
        except Exception as e:
            messagebox.showerror("Error", f"Failed to toggle SIP: {e}")
