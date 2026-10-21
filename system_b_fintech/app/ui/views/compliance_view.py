"""
Compliance & AML Monitoring View Component
Displays flagged AML alerts, transaction velocity surveillance, and audit evidence.
"""

import tkinter as tk
from tkinter import ttk, messagebox
import json
from psycopg2.extras import RealDictCursor

from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.db.connection import DatabaseAdapter

class ComplianceView(BaseView):
    def __init__(self, parent, session: SessionData, **kwargs):
        super().__init__(
            parent,
            title="Compliance & AML Surveillance Portal",
            subtitle="Financial crime investigation, high-value transaction monitoring & regulatory triage",
            icon="⚖️",
            **kwargs
        )
        self.session = session
        self.db = DatabaseAdapter()
        self.build_ui()
        self.load_alerts()

    def build_ui(self):
        # Top banner with AML Prototype indicator
        banner = tk.Frame(self.content_container, bg=Theme.DANGER_BG, padx=16, pady=10, highlightthickness=1, highlightbackground=Theme.DANGER)
        banner.pack(fill=tk.X, pady=(0, 16))

        tk.Label(banner, text="🚨 ACTIVE AML SURVEILLANCE & INVESTIGATION QUEUE", font=Theme.FONT_SUBTITLE, bg=Theme.DANGER_BG, fg=Theme.DANGER).pack(anchor=tk.W)
        tk.Label(
            banner,
            text="Note: Alert ALT-AML-DAVID-01 exercises the triage workflow for academic prototype AML evaluation.",
            font=Theme.FONT_SMALL,
            bg=Theme.DANGER_BG,
            fg=Theme.TEXT_SECONDARY
        ).pack(anchor=tk.W, pady=(2, 0))

        # Alerts Table Card
        card = self.create_card()
        card.pack(fill=tk.BOTH, expand=True)

        header_box = tk.Frame(card, bg=Theme.BG_CARD)
        header_box.pack(fill=tk.X, pady=(0, 8))
        tk.Label(header_box, text="Flagged Security & Fraud Alerts", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT)
        btn_refresh = tk.Button(header_box, text="🔄 Refresh Alerts", command=self.load_alerts, font=Theme.FONT_SMALL, bg=Theme.BG_CARD_ALT, fg=Theme.TEXT_PRIMARY, relief=tk.FLAT, padx=10, pady=3, cursor="hand2")
        btn_refresh.pack(side=tk.RIGHT)

        columns = ("alert_id", "user", "rule", "severity", "risk_score", "status", "created_at")
        self.tree = ttk.Treeview(card, columns=columns, show="headings", height=6)
        self.tree.heading("alert_id", text="Alert ID")
        self.tree.heading("user", text="Target User")
        self.tree.heading("rule", text="Triggered Rule")
        self.tree.heading("severity", text="Severity")
        self.tree.heading("risk_score", text="Risk Score")
        self.tree.heading("status", text="Status")
        self.tree.heading("created_at", text="Timestamp")

        self.tree.column("alert_id", width=140, anchor=tk.CENTER)
        self.tree.column("user", width=120, anchor=tk.W)
        self.tree.column("rule", width=220, anchor=tk.W)
        self.tree.column("severity", width=90, anchor=tk.CENTER)
        self.tree.column("risk_score", width=80, anchor=tk.CENTER)
        self.tree.column("status", width=90, anchor=tk.CENTER)
        self.tree.column("created_at", width=160, anchor=tk.CENTER)

        self.tree.pack(fill=tk.BOTH, expand=True, pady=(0, 12))
        self.tree.bind("<<TreeviewSelect>>", self.on_alert_select)

        # Alert Forensic Detail Box
        detail_frame = tk.Frame(card, bg=Theme.BG_CARD_ALT, padx=14, pady=10, highlightthickness=1, highlightbackground=Theme.BORDER_COLOR)
        detail_frame.pack(fill=tk.X)

        tk.Label(detail_frame, text="Alert Forensic Parameters & Metadata:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD_ALT, fg=Theme.INFO).pack(anchor=tk.W, pady=(0, 4))
        self.txt_details = tk.Text(detail_frame, height=4, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, font=Theme.FONT_MONO, relief=tk.FLAT, padx=8, pady=6)
        self.txt_details.pack(fill=tk.X)

    def load_alerts(self):
        for item in self.tree.get_children():
            self.tree.delete(item)

        self.alerts_cache = {}
        try:
            with self.db.get_connection() as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    cur.execute("""
                        SELECT a.alert_id, u.username, a.rule_name, a.severity, a.risk_score, a.details, a.status, a.created_at
                        FROM fraud_alerts a
                        LEFT JOIN users u ON a.user_id = u.user_id
                        ORDER BY a.created_at DESC;
                    """)
                    rows = cur.fetchall()
                    for r in rows:
                        self.alerts_cache[r["alert_id"]] = r
                        ts_str = r["created_at"].strftime("%Y-%m-%d %H:%M:%S") if r["created_at"] else "N/A"
                        self.tree.insert("", tk.END, values=(
                            r["alert_id"],
                            r["username"] or "Unknown",
                            r["rule_name"],
                            r["severity"],
                            r["risk_score"],
                            r["status"],
                            ts_str
                        ))
        except Exception as e:
            messagebox.showerror("Database Error", f"Failed to query fraud_alerts: {e}")

    def on_alert_select(self, event=None):
        selected = self.tree.selection()
        if not selected:
            return
        item = self.tree.item(selected[0])
        alert_id = item["values"][0]
        if alert_id in self.alerts_cache:
            data = self.alerts_cache[alert_id]
            self.txt_details.delete("1.0", tk.END)
            details_str = json.dumps(data["details"], indent=2) if isinstance(data["details"], (dict, list)) else str(data["details"])
            self.txt_details.insert(tk.END, f"Alert ID: {alert_id}\nRule: {data['rule_name']}\nSeverity: {data['severity']} | Risk Score: {data['risk_score']}\nDetails: {details_str}")
