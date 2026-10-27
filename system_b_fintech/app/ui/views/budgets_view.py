"""
Budgets & Spending Analytics View (Phase 15-C)
Provides retail personal financial management:
- Monthly spending category limits and real-time expense aggregation.
- Remaining budget calculations and threshold alerts (OK, WARNING, EXCEEDED).
- Category budget creation, limit adjustment, and deletion.
"""

import tkinter as tk
from tkinter import ttk, messagebox
from typing import Optional, Callable
from decimal import Decimal, InvalidOperation
from datetime import datetime

from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.controllers.customer_controller import CustomerController

class BudgetsView(BaseView):
    def __init__(self, parent, session: SessionData, **kwargs):
        super().__init__(
            parent,
            title="Budgets & Spending Analytics",
            subtitle="Category spending caps, real-time expense aggregation, and remaining-budget threshold tracking",
            icon="📉",
            **kwargs
        )
        self.session = session
        self.controller = CustomerController()
        self.current_month = datetime.now().strftime("%Y-%m")
        self.budget_data = {}

        self.build_ui()
        self.load_budgets()

    def build_ui(self):
        # 1. Metric Stat Pills Row & Month Selector
        top_bar = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        top_bar.pack(fill=tk.X, pady=(0, 16))

        self.card_total_budget = self.create_stat_pill(top_bar, "Total Monthly Budget", "$0.00", Theme.ACCENT_PRIMARY)
        self.card_total_budget.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))

        self.card_total_spent = self.create_stat_pill(top_bar, "Month-to-Date Spend", "$0.00", Theme.PURPLE)
        self.card_total_spent.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))

        self.card_total_rem = self.create_stat_pill(top_bar, "Remaining Budget", "$0.00", Theme.SUCCESS)
        self.card_total_rem.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 14))

        # Month Selector Box
        month_box = tk.Frame(top_bar, bg=Theme.BG_CARD, padx=14, pady=10, highlightthickness=1, highlightbackground=Theme.BORDER_COLOR)
        month_box.pack(side=tk.LEFT, fill=tk.Y)

        tk.Label(month_box, text="Calendar Month:", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_DIM).pack(anchor=tk.W)
        self.ent_month = tk.Entry(month_box, font=Theme.FONT_BODY_BOLD, bg=Theme.BG_INPUT, fg=Theme.ACCENT_PRIMARY, width=9, relief=tk.FLAT)
        self.ent_month.pack(side=tk.LEFT, pady=(4, 0), ipady=3)
        self.ent_month.insert(0, self.current_month)

        btn_refresh_month = tk.Button(
            month_box,
            text="🔄",
            command=self.on_month_change,
            font=Theme.FONT_BODY,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.TEXT_PRIMARY,
            relief=tk.FLAT,
            padx=6,
            pady=2,
            cursor="hand2"
        )
        btn_refresh_month.pack(side=tk.LEFT, padx=(6, 0), pady=(4, 0))

        # 2. Main Two-Column Layout
        container = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        container.pack(fill=tk.BOTH, expand=True)

        left_col = tk.Frame(container, bg=Theme.BG_MAIN)
        left_col.pack(side=tk.LEFT, fill=tk.BOTH, expand=True, padx=(0, 16))

        right_col = tk.Frame(container, bg=Theme.BG_MAIN, width=380)
        right_col.pack(side=tk.RIGHT, fill=tk.BOTH, expand=False)

        # -------------------------------------------------------------
        # Left Column: Category Budgets Treeview & Delete Action
        # -------------------------------------------------------------
        card_table = self.create_card(left_col, padding=16)
        card_table.pack(fill=tk.BOTH, expand=True, pady=(0, 14))

        tk.Label(card_table, text="Category Spending Allocations", font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 6))

        self.lbl_table_status = tk.Label(card_table, text="", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_table_status.pack(anchor=tk.W, pady=(0, 6))

        tbl_frame = tk.Frame(card_table, bg=Theme.BG_CARD)
        tbl_frame.pack(fill=tk.BOTH, expand=True)

        cols = ("category", "limit", "spent", "remaining", "percent", "status")
        self.tree_budgets = ttk.Treeview(tbl_frame, columns=cols, show="headings", height=8)
        self.tree_budgets.heading("category", text="Category")
        self.tree_budgets.heading("limit", text="Monthly Limit ($)")
        self.tree_budgets.heading("spent", text="Spent ($)")
        self.tree_budgets.heading("remaining", text="Remaining ($)")
        self.tree_budgets.heading("percent", text="% Used")
        self.tree_budgets.heading("status", text="Alert Level")

        self.tree_budgets.column("category", width=140, anchor=tk.W)
        self.tree_budgets.column("limit", width=110, anchor=tk.E)
        self.tree_budgets.column("spent", width=110, anchor=tk.E)
        self.tree_budgets.column("remaining", width=110, anchor=tk.E)
        self.tree_budgets.column("percent", width=80, anchor=tk.CENTER)
        self.tree_budgets.column("status", width=90, anchor=tk.CENTER)
        self.tree_budgets.pack(fill=tk.BOTH, expand=True)

        # Action bar under table
        btn_bar = tk.Frame(card_table, bg=Theme.BG_CARD)
        btn_bar.pack(fill=tk.X, pady=(10, 0))

        self.btn_del = tk.Button(
            btn_bar,
            text="🗑️ Delete Selected Budget",
            command=self.delete_selected_budget,
            font=Theme.FONT_BODY,
            bg=Theme.DANGER_BG,
            fg=Theme.DANGER,
            relief=tk.FLAT,
            padx=12,
            pady=4,
            cursor="hand2"
        )
        self.btn_del.pack(side=tk.LEFT)

        # -------------------------------------------------------------
        # Right Column: Set / Update Category Budget Card
        # -------------------------------------------------------------
        card_form = self.create_card(right_col, padding=20)
        card_form.pack(fill=tk.BOTH, expand=True)

        tk.Label(card_form, text="Set Category Budget", font=Theme.FONT_TITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        tk.Label(card_form, text="Define or adjust monthly expenditure caps.", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_MUTED).pack(anchor=tk.W, pady=(0, 16))

        self.lbl_form_status = tk.Label(card_form, text="", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_form_status.pack(anchor=tk.W, pady=(0, 8))

        # Category
        tk.Label(card_form, text="Spending Category:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        self.cat_var = tk.StringVar()
        self.cb_cat = ttk.Combobox(
            card_form,
            textvariable=self.cat_var,
            values=[
                "Groceries & Food",
                "Utilities & Household",
                "Dining & Entertainment",
                "Transportation & Fuel",
                "Healthcare & Medical",
                "Retail Shopping",
                "Investments & Savings",
                "General Miscellaneous"
            ],
            font=Theme.FONT_BODY
        )
        self.cb_cat.pack(fill=tk.X, pady=(0, 14), ipady=3)
        self.cb_cat.set("Groceries & Food")

        # Monthly Limit
        tk.Label(card_form, text="Monthly Limit ($):", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        self.ent_limit = tk.Entry(card_form, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, relief=tk.FLAT)
        self.ent_limit.pack(fill=tk.X, pady=(0, 16), ipady=4)
        self.ent_limit.insert(0, "600.0000")

        # Save Button
        btn_save = tk.Button(
            card_form,
            text="💾 Save Budget Limit",
            command=self.submit_save_budget,
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.ACCENT_PRIMARY,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=14,
            pady=8,
            cursor="hand2"
        )
        btn_save.pack(fill=tk.X, pady=(0, 20))

        # Insights Box
        insights = tk.Frame(card_form, bg=Theme.BG_CARD_ALT, padx=14, pady=12, highlightthickness=1, highlightbackground=Theme.BORDER_COLOR)
        insights.pack(fill=tk.X)

        tk.Label(insights, text="💡 Budget Monitoring Rules", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD_ALT, fg=Theme.TEXT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
        tips = (
            "• OK: Under 80% of limit consumed.\n"
            "• WARNING: 80% to 100% of limit reached.\n"
            "• EXCEEDED: Over 100% of limit spent.\n"
            "• Limits enforce financial awareness and aggregate live utility bills and debits."
        )
        tk.Label(insights, text=tips, font=Theme.FONT_SMALL, bg=Theme.BG_CARD_ALT, fg=Theme.TEXT_MUTED, justify=tk.LEFT).pack(anchor=tk.W)

    def on_month_change(self):
        m = self.ent_month.get().strip()
        if m:
            self.current_month = m
            self.load_budgets()

    def load_budgets(self):
        try:
            self.budget_data = self.controller.get_budgets(self.session, month_year=self.current_month)
            for row in self.tree_budgets.get_children():
                self.tree_budgets.delete(row)

            tot_bud = Decimal(str(self.budget_data.get("total_budget", "0")))
            tot_spent = Decimal(str(self.budget_data.get("total_spent", "0")))
            tot_rem = Decimal(str(self.budget_data.get("total_remaining", "0")))

            self.card_total_budget.winfo_children()[1].config(text=f"${tot_bud:,.2f}")
            self.card_total_spent.winfo_children()[1].config(text=f"${tot_spent:,.2f}")
            self.card_total_rem.winfo_children()[1].config(
                text=f"${tot_rem:,.2f}",
                fg=Theme.SUCCESS if tot_rem >= Decimal('0') else Theme.DANGER
            )

            categories = self.budget_data.get("categories", [])
            for c in categories:
                lim = Decimal(str(c["monthly_limit"]))
                spent = Decimal(str(c["spent"]))
                rem = Decimal(str(c["remaining"]))
                pct = c.get("percent_used", 0.0)
                alert = c.get("alert_level", "OK")

                self.tree_budgets.insert(
                    "",
                    tk.END,
                    iid=c["budget_id"],
                    values=(
                        c["category"],
                        f"${lim:,.4f}",
                        f"${spent:,.4f}",
                        f"${rem:,.4f}",
                        f"{pct:.1f}%",
                        f"● {alert}"
                    )
                )

        except Exception as e:
            self.lbl_table_status.config(text=f"Error loading budgets: {e}", fg=Theme.DANGER)

    def submit_save_budget(self):
        cat = self.cb_cat.get().strip()
        lim_str = self.ent_limit.get().strip()
        m = self.current_month

        if not cat:
            messagebox.showwarning("Validation Error", "Category name cannot be empty.")
            return

        try:
            lim = Decimal(lim_str)
        except (InvalidOperation, TypeError):
            messagebox.showwarning("Validation Error", "Please enter a valid numeric budget limit.")
            return

        try:
            res = self.controller.create_or_update_budget(
                session=self.session,
                category=cat,
                monthly_limit=lim,
                month_year=m
            )
            self.lbl_form_status.config(
                text=f"✓ Budget for '{cat}' set to ${res['monthly_limit']:,.4f}",
                fg=Theme.SUCCESS
            )
            self.load_budgets()
        except Exception as e:
            self.lbl_form_status.config(text=f"Save failed: {e}", fg=Theme.DANGER)
            messagebox.showerror("Budget Save Error", str(e))

    def delete_selected_budget(self):
        sel = self.tree_budgets.selection()
        if not sel:
            messagebox.showwarning("Selection Required", "Please select a budget from the table to delete.")
            return

        budget_id = sel[0]
        if not messagebox.askyesno("Confirm Delete", f"Are you sure you want to remove this budget allocation?"):
            return

        try:
            self.controller.delete_budget(self.session, budget_id)
            self.lbl_table_status.config(text="✓ Category budget deleted.", fg=Theme.SUCCESS)
            self.load_budgets()
        except Exception as e:
            self.lbl_table_status.config(text=f"Delete failed: {e}", fg=Theme.DANGER)
            messagebox.showerror("Delete Error", str(e))
