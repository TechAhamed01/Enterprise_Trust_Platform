"""
Security & Transaction Notifications View (Phase 15-C)
Provides retail notification hub:
- Real-time transactional alerts and security notifications.
- Filtering by unread status.
- Individual and bulk read status toggling.
- Detailed message inspection.
"""

import tkinter as tk
from tkinter import ttk, messagebox
from typing import Optional, Callable
from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.controllers.customer_controller import CustomerController

class NotificationsView(BaseView):
    def __init__(self, parent, session: SessionData, **kwargs):
        super().__init__(
            parent,
            title="Notifications & Security Alerts",
            subtitle="Transaction confirmations, account security alerts, and system notifications",
            icon="🔔",
            **kwargs
        )
        self.session = session
        self.controller = CustomerController()
        self.notifications_data = []

        self.build_ui()
        self.load_notifications()

    def build_ui(self):
        # 1. Summary Metrics & Controls Header Bar
        top_bar = tk.Frame(self.content_container, bg=Theme.BG_MAIN)
        top_bar.pack(fill=tk.X, pady=(0, 16))

        self.card_unread = self.create_stat_pill(top_bar, "Unread Alerts", "0", Theme.DANGER)
        self.card_unread.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 10))

        self.card_total = self.create_stat_pill(top_bar, "Total Notification History", "0", Theme.ACCENT_PRIMARY)
        self.card_total.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=(0, 16))

        # Action Buttons on Top Bar
        ctrl_box = tk.Frame(top_bar, bg=Theme.BG_CARD, padx=14, pady=10, highlightthickness=1, highlightbackground=Theme.BORDER_COLOR)
        ctrl_box.pack(side=tk.LEFT, fill=tk.Y)

        self.unread_var = tk.BooleanVar(value=False)
        self.chk_unread = tk.Checkbutton(
            ctrl_box,
            text="Unread Only",
            variable=self.unread_var,
            command=self.load_notifications,
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_PRIMARY,
            selectcolor=Theme.BG_INPUT,
            activebackground=Theme.BG_CARD
        )
        self.chk_unread.pack(side=tk.LEFT, padx=(0, 12))

        btn_mark_all = tk.Button(
            ctrl_box,
            text="✓✓ Mark All Read",
            command=self.mark_all_read,
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.ACCENT_PRIMARY,
            relief=tk.FLAT,
            padx=10,
            pady=3,
            cursor="hand2"
        )
        btn_mark_all.pack(side=tk.LEFT, padx=(0, 8))

        btn_refresh = tk.Button(
            ctrl_box,
            text="🔄 Refresh",
            command=self.load_notifications,
            font=Theme.FONT_BODY,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.TEXT_PRIMARY,
            relief=tk.FLAT,
            padx=8,
            pady=3,
            cursor="hand2"
        )
        btn_refresh.pack(side=tk.LEFT)

        # 2. Main Notification Card
        card_main = self.create_card(self.content_container, padding=16)
        card_main.pack(fill=tk.BOTH, expand=True)

        self.lbl_status = tk.Label(card_main, text="", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_status.pack(anchor=tk.W, pady=(0, 6))

        tbl_frame = tk.Frame(card_main, bg=Theme.BG_CARD)
        tbl_frame.pack(fill=tk.BOTH, expand=True)

        cols = ("id", "status", "message", "timestamp")
        self.tree_notifs = ttk.Treeview(tbl_frame, columns=cols, show="headings", height=10)
        self.tree_notifs.heading("id", text="Alert ID")
        self.tree_notifs.heading("status", text="State")
        self.tree_notifs.heading("message", text="Notification Content")
        self.tree_notifs.heading("timestamp", text="Received At")

        self.tree_notifs.column("id", width=110, anchor=tk.W)
        self.tree_notifs.column("status", width=80, anchor=tk.CENTER)
        self.tree_notifs.column("message", width=460, anchor=tk.W)
        self.tree_notifs.column("timestamp", width=140, anchor=tk.CENTER)
        self.tree_notifs.pack(fill=tk.BOTH, expand=True)
        self.tree_notifs.bind("<<TreeviewSelect>>", self.on_notification_selected)

        # Bottom Bar: Mark single read and detailed preview
        bottom_box = tk.Frame(card_main, bg=Theme.BG_CARD)
        bottom_box.pack(fill=tk.X, pady=(12, 0))

        self.btn_mark_single = tk.Button(
            bottom_box,
            text="✓ Mark Selected as Read",
            command=self.mark_selected_read,
            font=Theme.FONT_BODY_BOLD,
            bg=Theme.SUCCESS,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=14,
            pady=5,
            cursor="hand2",
            state=tk.DISABLED
        )
        self.btn_mark_single.pack(side=tk.LEFT, padx=(0, 16))

        self.lbl_selected_msg = tk.Label(
            bottom_box,
            text="Select a notification to view details or mark as read.",
            font=Theme.FONT_BODY,
            bg=Theme.BG_CARD,
            fg=Theme.TEXT_MUTED
        )
        self.lbl_selected_msg.pack(side=tk.LEFT, fill=tk.X, expand=True)

    def load_notifications(self):
        unread_only = self.unread_var.get()
        try:
            self.notifications_data = self.controller.get_notifications(self.session, unread_only=unread_only)
            for row in self.tree_notifs.get_children():
                self.tree_notifs.delete(row)

            unread_cnt = 0
            for n in self.notifications_data:
                is_read = n.get("is_read", False)
                if not is_read:
                    unread_cnt += 1
                status_str = "READ" if is_read else "● UNREAD"
                ts_str = n["created_at"].strftime("%Y-%m-%d %H:%M") if n.get("created_at") else "—"

                self.tree_notifs.insert(
                    "",
                    tk.END,
                    iid=n["notification_id"],
                    values=(
                        n["notification_id"][:12] + "...",
                        status_str,
                        n.get("message", ""),
                        ts_str
                    )
                )

            self.card_unread.winfo_children()[1].config(text=str(unread_cnt))
            # If not in unread_only mode, we can show total length
            if not unread_only:
                self.card_total.winfo_children()[1].config(text=str(len(self.notifications_data)))

            self.btn_mark_single.config(state=tk.DISABLED)
            self.lbl_selected_msg.config(text="Select a notification to view details or mark as read.", fg=Theme.TEXT_MUTED)

        except Exception as e:
            self.lbl_status.config(text=f"Error loading notifications: {e}", fg=Theme.DANGER)

    def on_notification_selected(self, event):
        sel = self.tree_notifs.selection()
        if not sel:
            self.btn_mark_single.config(state=tk.DISABLED)
            return

        nid = sel[0]
        match = next((n for n in self.notifications_data if n["notification_id"] == nid), None)
        if match:
            self.lbl_selected_msg.config(text=f"Selected: {match.get('message', '')}", fg=Theme.TEXT_PRIMARY)
            if not match.get("is_read", False):
                self.btn_mark_single.config(state=tk.NORMAL)
            else:
                self.btn_mark_single.config(state=tk.DISABLED)

    def mark_selected_read(self):
        sel = self.tree_notifs.selection()
        if not sel:
            return

        nid = sel[0]
        try:
            self.controller.mark_notification_read(self.session, nid)
            self.lbl_status.config(text="✓ Notification marked as read.", fg=Theme.SUCCESS)
            self.load_notifications()
        except Exception as e:
            self.lbl_status.config(text=f"Error updating notification: {e}", fg=Theme.DANGER)
            messagebox.showerror("Error", str(e))

    def mark_all_read(self):
        try:
            cnt = self.controller.mark_all_notifications_read(self.session)
            self.lbl_status.config(text=f"✓ Marked {cnt} notifications as read.", fg=Theme.SUCCESS)
            self.load_notifications()
        except Exception as e:
            self.lbl_status.config(text=f"Error updating notifications: {e}", fg=Theme.DANGER)
            messagebox.showerror("Error", str(e))
