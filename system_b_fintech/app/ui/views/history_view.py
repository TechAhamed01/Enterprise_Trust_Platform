"""
Transaction History & Statement Auditing View (Phase 15-C)
Provides comprehensive financial ledger auditing:
- Multi-criteria filtering (transaction type, date range, search query).
- True server-side / database pagination (limit, offset, total records, page navigation).
- Multi-format statement export (CSV and JSON).
"""

import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from typing import Optional, Callable
from decimal import Decimal
import os

from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.controllers.customer_controller import CustomerController

class HistoryView(BaseView):
    def __init__(self, parent, session: SessionData, **kwargs):
        super().__init__(
            parent,
            title="Transaction History & Statement Auditing",
            subtitle="Searchable audit ledger with server-side pagination, date range filtering, and CSV/JSON export",
            icon="📜",
            **kwargs
        )
        self.session = session
        self.controller = CustomerController()

        # Pagination state
        self.page_size = 15
        self.current_offset = 0
        self.total_count = 0
        self.current_page = 1

        self.build_ui()
        self.load_history()

    def build_ui(self):
        # 1. Filter and Search Control Bar Card
        card_filter = self.create_card(self.content_container, padding=14)
        card_filter.pack(fill=tk.X, pady=(0, 12))

        filter_row1 = tk.Frame(card_filter, bg=Theme.BG_CARD)
        filter_row1.pack(fill=tk.X, pady=(0, 8))

        # Search Query
        tk.Label(filter_row1, text="🔍 Search:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT, padx=(0, 6))
        self.ent_search = tk.Entry(filter_row1, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, width=20, relief=tk.FLAT)
        self.ent_search.pack(side=tk.LEFT, padx=(0, 16), ipady=3)
        self.ent_search.bind("<Return>", lambda e: self.apply_filters())

        # Transaction Type
        tk.Label(filter_row1, text="Type:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT, padx=(0, 6))
        self.type_var = tk.StringVar(value="ALL")
        self.cb_type = ttk.Combobox(
            filter_row1,
            textvariable=self.type_var,
            values=[
                "ALL",
                "TRANSFER",
                "BILL_PAYMENT",
                "LOAN_REPAYMENT",
                "INVESTMENT_BUY",
                "INVESTMENT_SELL",
                "WALLET_TOPUP",
                "WALLET_P2P",
                "WALLET_CASHOUT"
            ],
            state="readonly",
            width=18,
            font=Theme.FONT_BODY
        )
        self.cb_type.pack(side=tk.LEFT, padx=(0, 16))

        # Date Range
        tk.Label(filter_row1, text="From:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT, padx=(0, 6))
        self.ent_start = tk.Entry(filter_row1, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, width=11, relief=tk.FLAT)
        self.ent_start.pack(side=tk.LEFT, padx=(0, 8), ipady=3)

        tk.Label(filter_row1, text="To:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT, padx=(0, 6))
        self.ent_end = tk.Entry(filter_row1, font=Theme.FONT_BODY, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, width=11, relief=tk.FLAT)
        self.ent_end.pack(side=tk.LEFT, padx=(0, 16), ipady=3)

        # Action Buttons
        btn_apply = tk.Button(
            filter_row1,
            text="Filter Results",
            command=self.apply_filters,
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.ACCENT_PRIMARY,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=12,
            pady=4,
            cursor="hand2"
        )
        btn_apply.pack(side=tk.LEFT, padx=(0, 8))

        btn_reset = tk.Button(
            filter_row1,
            text="Reset",
            command=self.reset_filters,
            font=Theme.FONT_BODY,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.TEXT_PRIMARY,
            relief=tk.FLAT,
            padx=10,
            pady=4,
            cursor="hand2"
        )
        btn_reset.pack(side=tk.LEFT, padx=(0, 20))

        # Export Buttons on right
        btn_exp_csv = tk.Button(
            filter_row1,
            text="📥 Export CSV",
            command=lambda: self.export_data("csv"),
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.TEXT_PRIMARY,
            relief=tk.FLAT,
            padx=10,
            pady=4,
            cursor="hand2"
        )
        btn_exp_csv.pack(side=tk.RIGHT, padx=(6, 0))

        btn_exp_json = tk.Button(
            filter_row1,
            text="📥 Export JSON",
            command=lambda: self.export_data("json"),
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.TEXT_PRIMARY,
            relief=tk.FLAT,
            padx=10,
            pady=4,
            cursor="hand2"
        )
        btn_exp_json.pack(side=tk.RIGHT)

        # 2. Main Ledger Treeview Card
        card_table = self.create_card(self.content_container, padding=16)
        card_table.pack(fill=tk.BOTH, expand=True)

        self.lbl_status = tk.Label(card_table, text="", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_status.pack(anchor=tk.W, pady=(0, 6))

        tbl_frame = tk.Frame(card_table, bg=Theme.BG_CARD)
        tbl_frame.pack(fill=tk.BOTH, expand=True)

        cols = ("tx_id", "timestamp", "type", "sender", "receiver", "amount", "status", "remarks")
        self.tree_tx = ttk.Treeview(tbl_frame, columns=cols, show="headings", height=12)
        self.tree_tx.heading("tx_id", text="Transaction ID")
        self.tree_tx.heading("timestamp", text="Timestamp (UTC)")
        self.tree_tx.heading("type", text="Type")
        self.tree_tx.heading("sender", text="Sender Account")
        self.tree_tx.heading("receiver", text="Receiver / Target")
        self.tree_tx.heading("amount", text="Amount ($)")
        self.tree_tx.heading("status", text="Status")
        self.tree_tx.heading("remarks", text="Remarks & Memo")

        self.tree_tx.column("tx_id", width=140, anchor=tk.W)
        self.tree_tx.column("timestamp", width=130, anchor=tk.CENTER)
        self.tree_tx.column("type", width=120, anchor=tk.CENTER)
        self.tree_tx.column("sender", width=110, anchor=tk.W)
        self.tree_tx.column("receiver", width=110, anchor=tk.W)
        self.tree_tx.column("amount", width=100, anchor=tk.E)
        self.tree_tx.column("status", width=90, anchor=tk.CENTER)
        self.tree_tx.column("remarks", width=220, anchor=tk.W)
        self.tree_tx.pack(fill=tk.BOTH, expand=True)

        # 3. Pagination Footer Bar
        page_bar = tk.Frame(card_table, bg=Theme.BG_CARD)
        page_bar.pack(fill=tk.X, pady=(12, 0))

        self.lbl_page_info = tk.Label(page_bar, text="Showing 0 to 0 of 0 records", font=Theme.FONT_BODY, bg=Theme.BG_CARD, fg=Theme.TEXT_MUTED)
        self.lbl_page_info.pack(side=tk.LEFT)

        nav_box = tk.Frame(page_bar, bg=Theme.BG_CARD)
        nav_box.pack(side=tk.RIGHT)

        self.btn_prev = tk.Button(
            nav_box,
            text="◀ Previous",
            command=self.prev_page,
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.TEXT_PRIMARY,
            relief=tk.FLAT,
            padx=10,
            pady=3,
            cursor="hand2"
        )
        self.btn_prev.pack(side=tk.LEFT, padx=(0, 8))

        self.lbl_page_num = tk.Label(nav_box, text="Page 1", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.ACCENT_PRIMARY)
        self.lbl_page_num.pack(side=tk.LEFT, padx=(0, 8))

        self.btn_next = tk.Button(
            nav_box,
            text="Next ▶",
            command=self.next_page,
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.TEXT_PRIMARY,
            relief=tk.FLAT,
            padx=10,
            pady=3,
            cursor="hand2"
        )
        self.btn_next.pack(side=tk.LEFT, padx=(0, 16))

        tk.Label(nav_box, text="Page Size:", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.TEXT_DIM).pack(side=tk.LEFT, padx=(0, 4))
        self.size_var = tk.StringVar(value="15")
        self.cb_size = ttk.Combobox(nav_box, textvariable=self.size_var, values=["10", "15", "25", "50"], state="readonly", width=4, font=Theme.FONT_SMALL)
        self.cb_size.pack(side=tk.LEFT)
        self.cb_size.bind("<<ComboboxSelected>>", self.on_page_size_change)

    def load_history(self):
        tx_type = self.type_var.get()
        search = self.ent_search.get().strip() or None
        start = self.ent_start.get().strip() or None
        end = self.ent_end.get().strip() or None

        try:
            res = self.controller.get_transaction_history(
                session=self.session,
                limit=self.page_size,
                offset=self.current_offset,
                tx_type=tx_type,
                search=search,
                start_date=start,
                end_date=end
            )
            self.total_count = res.get("total_count", 0)
            records = res.get("transactions", [])

            for row in self.tree_tx.get_children():
                self.tree_tx.delete(row)

            for t in records:
                ts_str = t["timestamp"].strftime("%Y-%m-%d %H:%M") if t.get("timestamp") else "—"
                amt = Decimal(str(t["amount"]))
                self.tree_tx.insert(
                    "",
                    tk.END,
                    iid=t["transaction_id"],
                    values=(
                        t["transaction_id"],
                        ts_str,
                        t.get("transaction_type", "—"),
                        t.get("sender_account_id") or "WALLET/EXT",
                        t.get("receiver_account_id") or "—",
                        f"${amt:,.4f}",
                        t.get("status", "COMPLETED"),
                        t.get("remarks") or ""
                    )
                )

            start_idx = self.current_offset + 1 if self.total_count > 0 else 0
            end_idx = min(self.current_offset + len(records), self.total_count)
            self.lbl_page_info.config(text=f"Showing {start_idx} to {end_idx} of {self.total_count} transactions")

            max_page = max(1, (self.total_count + self.page_size - 1) // self.page_size) if self.total_count > 0 else 1
            self.current_page = (self.current_offset // self.page_size) + 1
            self.lbl_page_num.config(text=f"Page {self.current_page} of {max_page}")

            self.btn_prev.config(state=tk.NORMAL if self.current_offset > 0 else tk.DISABLED)
            self.btn_next.config(state=tk.NORMAL if (self.current_offset + self.page_size) < self.total_count else tk.DISABLED)

        except Exception as e:
            self.lbl_status.config(text=f"Error loading transaction history: {e}", fg=Theme.DANGER)

    def apply_filters(self):
        self.current_offset = 0
        self.load_history()

    def reset_filters(self):
        self.type_var.set("ALL")
        self.ent_search.delete(0, tk.END)
        self.ent_start.delete(0, tk.END)
        self.ent_end.delete(0, tk.END)
        self.current_offset = 0
        self.load_history()

    def prev_page(self):
        if self.current_offset >= self.page_size:
            self.current_offset -= self.page_size
            self.load_history()

    def next_page(self):
        if (self.current_offset + self.page_size) < self.total_count:
            self.current_offset += self.page_size
            self.load_history()

    def on_page_size_change(self, event):
        try:
            self.page_size = int(self.size_var.get())
            self.current_offset = 0
            self.load_history()
        except ValueError:
            pass

    def export_data(self, format_type: str):
        tx_type = self.type_var.get()
        search = self.ent_search.get().strip() or None
        try:
            content = self.controller.export_transactions(
                session=self.session,
                format=format_type,
                tx_type=tx_type,
                search=search
            )
            file_ext = ".csv" if format_type == "csv" else ".json"
            fpath = filedialog.asksaveasfilename(
                title=f"Export Transactions ({format_type.upper()})",
                defaultextension=file_ext,
                filetypes=[(f"{format_type.upper()} Files", f"*{file_ext}")]
            )
            if fpath:
                with open(fpath, "w", encoding="utf-8") as f:
                    f.write(content)
                self.lbl_status.config(text=f"✓ Statement successfully exported to {os.path.basename(fpath)}", fg=Theme.SUCCESS)
                messagebox.showinfo("Export Complete", f"Statement exported successfully to:\n{fpath}")
        except Exception as e:
            self.lbl_status.config(text=f"Export failed: {e}", fg=Theme.DANGER)
            messagebox.showerror("Export Error", str(e))
