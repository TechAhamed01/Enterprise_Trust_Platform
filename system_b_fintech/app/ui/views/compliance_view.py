"""
Compliance & AML Monitoring View Component (Phase 15-D)
Displays flagged AML alerts, transaction velocity surveillance, and audit evidence.
Provides triage decision recording and synthetic AML screening triggers.
"""

import logging
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
import json
from decimal import Decimal
from psycopg2.extras import RealDictCursor

from app.ui.theme import Theme
from app.ui.views.base_view import BaseView
from app.controllers.auth_controller import SessionData
from app.controllers.compliance_controller import ComplianceController
from app.db.connection import DatabaseAdapter

logger = logging.getLogger(__name__)

class ComplianceView(BaseView):
    def __init__(self, parent, session: SessionData, **kwargs):
        self.initial_mode = kwargs.pop("initial_mode", "compliance_portal")
        super().__init__(
            parent,
            title="Compliance & AML Surveillance Portal",
            subtitle="Financial crime investigation, high-value transaction monitoring & regulatory triage",
            icon="⚖️",
            **kwargs
        )
        self.session = session
        self.db = DatabaseAdapter()
        self.controller = ComplianceController(db_adapter=self.db)
        self.alerts_cache = {}

        self.build_ui()
        self.load_alerts()
        self.load_ledger()

        if self.initial_mode == "reports_audit":
            self.after(200, self.show_compliance_report)

    def build_ui(self):
        # Top banner with AML Prototype indicator
        banner = tk.Frame(self.content_container, bg=Theme.DANGER_BG, padx=16, pady=10, highlightthickness=1, highlightbackground=Theme.DANGER)
        banner.pack(fill=tk.X, pady=(0, 16))

        tk.Label(banner, text="🚨 ACTIVE AML SURVEILLANCE & INVESTIGATION QUEUE", font=Theme.FONT_SUBTITLE, bg=Theme.DANGER_BG, fg=Theme.DANGER).pack(anchor=tk.W)
        tk.Label(
            banner,
            text="Synthetic AML Screening Prototype: Evaluates high-value transfers (>$50,000) and rapid velocity bursts. For review only.",
            font=Theme.FONT_SMALL,
            bg=Theme.DANGER_BG,
            fg=Theme.TEXT_SECONDARY
        ).pack(anchor=tk.W, pady=(2, 0))

        # Alerts Table Card
        card = self.create_card(padding=14)
        card.pack(fill=tk.BOTH, expand=True)

        header_box = tk.Frame(card, bg=Theme.BG_CARD)
        header_box.pack(fill=tk.X, pady=(0, 8))
        tk.Label(header_box, text="Flagged Security & Fraud Alerts", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT)

        btn_box = tk.Frame(header_box, bg=Theme.BG_CARD)
        btn_box.pack(side=tk.RIGHT)

        btn_aml = tk.Button(
            btn_box,
            text="⚡ Run AML Screening",
            command=self.run_aml_screening,
            font=Theme.FONT_BADGE,
            bg=Theme.ACCENT_PRIMARY,
            fg=Theme.TEXT_INVERSE,
            relief=tk.FLAT,
            padx=10,
            pady=3,
            cursor="hand2"
        )
        btn_aml.pack(side=tk.LEFT, padx=(0, 8))

        btn_refresh = tk.Button(
            btn_box,
            text="🔄 Refresh Alerts",
            command=self.load_alerts,
            font=Theme.FONT_SMALL,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.TEXT_PRIMARY,
            relief=tk.FLAT,
            padx=10,
            pady=3,
            cursor="hand2"
        )
        btn_refresh.pack(side=tk.LEFT)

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

        self.tree.pack(fill=tk.BOTH, expand=True, pady=(0, 10))
        self.tree.bind("<<TreeviewSelect>>", self.on_alert_select)

        # Triage Action Controls Bar
        triage_bar = tk.Frame(card, bg=Theme.BG_CARD)
        triage_bar.pack(fill=tk.X, pady=(0, 10))

        tk.Label(triage_bar, text="Triage Actions:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT, padx=(0, 8))

        btn_inv = tk.Button(
            triage_bar,
            text="🔍 Investigate",
            command=lambda: self.on_triage_alert("UNDER_INVESTIGATION"),
            font=Theme.FONT_BADGE,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.ACCENT_PRIMARY,
            relief=tk.FLAT,
            padx=8,
            pady=3,
            cursor="hand2"
        )
        btn_inv.pack(side=tk.LEFT, padx=(0, 6))

        btn_dismiss = tk.Button(
            triage_bar,
            text="✓ Dismiss",
            command=lambda: self.on_triage_alert("DISMISSED"),
            font=Theme.FONT_BADGE,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.SUCCESS,
            relief=tk.FLAT,
            padx=8,
            pady=3,
            cursor="hand2"
        )
        btn_dismiss.pack(side=tk.LEFT, padx=(0, 6))

        btn_fraud = tk.Button(
            triage_bar,
            text="🚨 Confirm Fraud",
            command=lambda: self.on_triage_alert("CONFIRMED_FRAUD"),
            font=Theme.FONT_BADGE,
            bg=Theme.DANGER_BG,
            fg=Theme.DANGER,
            relief=tk.FLAT,
            padx=8,
            pady=3,
            cursor="hand2"
        )
        btn_fraud.pack(side=tk.LEFT, padx=(0, 6))

        btn_escalate = tk.Button(
            triage_bar,
            text="⚠️ Escalate",
            command=lambda: self.on_triage_alert("ESCALATED"),
            font=Theme.FONT_BADGE,
            bg=Theme.WARNING_BG,
            fg=Theme.WARNING,
            relief=tk.FLAT,
            padx=8,
            pady=3,
            cursor="hand2"
        )
        btn_escalate.pack(side=tk.LEFT)

        self.lbl_triage_status = tk.Label(triage_bar, text="", font=Theme.FONT_SMALL, bg=Theme.BG_CARD, fg=Theme.SUCCESS)
        self.lbl_triage_status.pack(side=tk.LEFT, padx=(12, 0))

        # Alert Forensic Detail Box
        detail_frame = tk.Frame(card, bg=Theme.BG_CARD_ALT, padx=14, pady=10, highlightthickness=1, highlightbackground=Theme.BORDER_COLOR)
        detail_frame.pack(fill=tk.X)

        tk.Label(detail_frame, text="Alert Forensic Parameters & Metadata:", font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD_ALT, fg=Theme.INFO).pack(anchor=tk.W, pady=(0, 4))
        self.txt_details = tk.Text(detail_frame, height=4, bg=Theme.BG_INPUT, fg=Theme.TEXT_PRIMARY, font=Theme.FONT_MONO, relief=tk.FLAT, padx=8, pady=6)
        self.txt_details.pack(fill=tk.X)

        # 2. Transaction Audit Ledger Card
        card_ledger = self.create_card(padding=14)
        card_ledger.pack(fill=tk.BOTH, expand=True, pady=(14, 0))

        head_ledger = tk.Frame(card_ledger, bg=Theme.BG_CARD)
        head_ledger.pack(fill=tk.X, pady=(0, 8))
        tk.Label(head_ledger, text="📜 Enterprise Transaction Audit Ledger", font=Theme.FONT_SUBTITLE, bg=Theme.BG_CARD, fg=Theme.ACCENT_PRIMARY).pack(side=tk.LEFT)

        btn_box_l = tk.Frame(head_ledger, bg=Theme.BG_CARD)
        btn_box_l.pack(side=tk.RIGHT)

        btn_report = tk.Button(
            btn_box_l,
            text="📑 Audit Summary Report",
            command=self.show_compliance_report,
            font=Theme.FONT_BADGE,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.ACCENT_PRIMARY,
            relief=tk.FLAT,
            padx=10,
            pady=3,
            cursor="hand2"
        )
        btn_report.pack(side=tk.LEFT, padx=(0, 8))

        btn_refresh_l = tk.Button(
            btn_box_l,
            text="🔄 Refresh Ledger",
            command=self.load_ledger,
            font=Theme.FONT_SMALL,
            bg=Theme.BG_CARD_ALT,
            fg=Theme.TEXT_PRIMARY,
            relief=tk.FLAT,
            padx=10,
            pady=3,
            cursor="hand2"
        )
        btn_refresh_l.pack(side=tk.LEFT)

        cols_l = ("tx_id", "sender", "receiver", "amount", "type", "status", "timestamp")
        self.tree_ledger = ttk.Treeview(card_ledger, columns=cols_l, show="headings", height=4)
        self.tree_ledger.heading("tx_id", text="Transaction ID")
        self.tree_ledger.heading("sender", text="Sender")
        self.tree_ledger.heading("receiver", text="Receiver")
        self.tree_ledger.heading("amount", text="Amount ($)")
        self.tree_ledger.heading("type", text="Type")
        self.tree_ledger.heading("status", text="Status")
        self.tree_ledger.heading("timestamp", text="Timestamp (UTC)")

        self.tree_ledger.column("tx_id", width=140, anchor=tk.CENTER)
        self.tree_ledger.column("sender", width=110, anchor=tk.W)
        self.tree_ledger.column("receiver", width=110, anchor=tk.W)
        self.tree_ledger.column("amount", width=100, anchor=tk.E)
        self.tree_ledger.column("type", width=90, anchor=tk.CENTER)
        self.tree_ledger.column("status", width=80, anchor=tk.CENTER)
        self.tree_ledger.column("timestamp", width=140, anchor=tk.CENTER)
        self.tree_ledger.pack(fill=tk.BOTH, expand=True)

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

    def load_ledger(self):
        if not hasattr(self, "tree_ledger"):
            return
        for item in self.tree_ledger.get_children():
            self.tree_ledger.delete(item)
        try:
            res = self.controller.get_compliance_ledger(self.session, limit=25)
            for tx in res.get("transactions", []):
                ts = tx.get("timestamp")
                ts_str = ts.strftime("%Y-%m-%d %H:%M") if hasattr(ts, "strftime") else str(ts or "N/A")
                self.tree_ledger.insert("", tk.END, values=(
                    str(tx.get("transaction_id", ""))[:16] + "...",
                    tx.get("sender_account_id") or "—",
                    tx.get("receiver_account_id") or "—",
                    f"${Decimal(str(tx.get('amount', 0))):,.2f}",
                    tx.get("transaction_type") or "TRANSFER",
                    tx.get("status") or "COMPLETED",
                    ts_str
                ))
        except Exception as e:
            logger.error("Failed to load compliance ledger: %s", e)

    def show_compliance_report(self):
        try:
            report = self.controller.export_compliance_report(self.session)
            modal = tk.Toplevel(self)
            modal.title("Enterprise Compliance Audit Summary")
            modal.geometry("540x420")
            modal.configure(bg=Theme.BG_MAIN)
            modal.transient(self)
            modal.grab_set()

            frame = tk.Frame(modal, bg=Theme.BG_MAIN, padx=20, pady=20)
            frame.pack(fill=tk.BOTH, expand=True)

            tk.Label(frame, text=report.get("report_title", "Compliance Report"), font=Theme.FONT_TITLE, bg=Theme.BG_MAIN, fg=Theme.ACCENT_PRIMARY).pack(anchor=tk.W, pady=(0, 4))
            tk.Label(frame, text=f"Generated by: {report.get('analyst', 'N/A')} | {report.get('generated_at', '')[:19]}", font=Theme.FONT_SMALL, bg=Theme.BG_MAIN, fg=Theme.TEXT_SECONDARY).pack(anchor=tk.W, pady=(0, 12))

            card = tk.Frame(frame, bg=Theme.BG_CARD, padx=16, pady=14, highlightthickness=1, highlightbackground=Theme.BORDER_COLOR)
            card.pack(fill=tk.BOTH, expand=True, pady=(0, 12))

            metrics = [
                ("Monitored Transactions:", str(report.get("monitored_transactions", 0))),
                ("Total Settled Volume:", f"${Decimal(str(report.get('total_settled_volume', 0))):,.2f}"),
                ("High-Value Transactions (>$50,000):", str(report.get("high_value_transactions", 0))),
                ("Active Alerts Breakdown:", json.dumps(report.get("alert_status_breakdown", {})))
            ]
            for label, val in metrics:
                row = tk.Frame(card, bg=Theme.BG_CARD)
                row.pack(fill=tk.X, pady=4)
                tk.Label(row, text=label, font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD, fg=Theme.TEXT_PRIMARY).pack(side=tk.LEFT)
                tk.Label(row, text=val, font=Theme.FONT_BODY, bg=Theme.BG_CARD, fg=Theme.ACCENT_PRIMARY).pack(side=tk.RIGHT)

            disclaimer_box = tk.Frame(card, bg=Theme.BG_CARD_ALT, padx=10, pady=8)
            disclaimer_box.pack(fill=tk.X, pady=(10, 0))
            tk.Label(disclaimer_box, text=report.get("regulatory_disclaimer", ""), font=Theme.FONT_SMALL, bg=Theme.BG_CARD_ALT, fg=Theme.WARNING, wraplength=460, justify=tk.LEFT).pack(anchor=tk.W)

            btn_close = tk.Button(frame, text="Close Report", command=modal.destroy, font=Theme.FONT_BODY_BOLD, bg=Theme.BG_CARD_ALT, fg=Theme.TEXT_PRIMARY, relief=tk.FLAT, padx=14, pady=6, cursor="hand2")
            btn_close.pack(anchor=tk.E)
        except Exception as e:
            messagebox.showerror("Compliance Report Error", str(e))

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

    def on_triage_alert(self, new_status: str):
        selected = self.tree.selection()
        if not selected:
            messagebox.showwarning("Selection Required", "Please select an alert from the table to triage.")
            return

        alert_id = self.tree.item(selected[0])["values"][0]
        notes = simpledialog.askstring("Triage Notes", f"Enter investigation/triage rationale for '{new_status}':")
        if not notes or not notes.strip():
            messagebox.showwarning("Notes Required", "Resolution rationale notes are mandatory for compliance auditability.")
            return

        try:
            res = self.controller.triage_fraud_alert(self.session, alert_id=alert_id, new_status=new_status, resolution_notes=notes)
            self.lbl_triage_status.config(text=f"✓ Alert {alert_id} set to {new_status}", fg=Theme.SUCCESS)
            self.load_alerts()
        except Exception as e:
            messagebox.showerror("Triage Error", str(e))

    def run_aml_screening(self):
        try:
            res = self.controller.screen_transactions_for_aml(self.session)
            msg = f"Screened {res['scanned_transactions']} transactions.\nNew Alerts Created: {res['new_alerts_created']}\nThreshold: {res['high_value_threshold']}"
            messagebox.showinfo("AML Screening Finished", msg)
            self.load_alerts()
        except Exception as e:
            messagebox.showerror("AML Screening Error", str(e))
