import tkinter as tk
from tkinter import ttk, messagebox, simpledialog
import requests
import json
import threading
import time

API_URL = "http://localhost:8001/api/v1"

class AdminDashboard(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("System A: Enterprise Trust Platform - Security Operations Center")
        self.geometry("1150x760")
        self.configure(padx=20, pady=20)
        
        self.incidents_data = {}
        self.tree_item_map = {}   # maps incident_id -> tree item ID
        self.proof_cache = {}      # maps record_id -> proof payload
        self._is_updating_tree = False
        self._is_fetching_incidents = False
        self._is_fetching_ledger = False
        self._active_selected_iid = None
        self._search_filter = ""
        self._status_filter = "ALL"
        
        self.setup_ui()
        self.start_background_polling()

    def setup_ui(self):
        # 1. Top Header Bar with Blockchain Ledger Indicator
        header_frame = tk.Frame(self)
        header_frame.pack(fill=tk.X, pady=(0, 10))

        header = tk.Label(
            header_frame,
            text="🚨 Active Security Incidents (TAMPERING DETECTED)",
            font=("Arial", 16, "bold"),
            fg="#DC2626"
        )
        header.pack(side=tk.LEFT)

        # Blockchain Ledger Status Telemetry Badge (Workstream 19)
        self.ledger_status_lbl = tk.Label(
            header_frame,
            text="LEDGER: CONNECTING...",
            font=("Arial", 10, "bold"),
            fg="#64748B",
            bg="#F1F5F9",
            padx=12,
            pady=5,
            relief=tk.RIDGE
        )
        self.ledger_status_lbl.pack(side=tk.RIGHT)

        # 2. Filter & Search Toolbar
        filter_bar = tk.Frame(self, pady=6)
        filter_bar.pack(fill=tk.X, pady=(0, 6))

        tk.Label(filter_bar, text="Filter Status:", font=("Arial", 9, "bold")).pack(side=tk.LEFT, padx=(0, 4))
        self.status_combo = ttk.Combobox(
            filter_bar,
            values=["ALL", "OPEN", "RESOLVED"],
            state="readonly",
            width=10,
            font=("Arial", 9)
        )
        self.status_combo.set("ALL")
        self.status_combo.pack(side=tk.LEFT, padx=(0, 15))
        self.status_combo.bind("<<ComboboxSelected>>", self.on_filter_changed)

        tk.Label(filter_bar, text="Search Record/Table:", font=("Arial", 9, "bold")).pack(side=tk.LEFT, padx=(0, 4))
        self.search_entry = tk.Entry(filter_bar, font=("Arial", 9), width=22)
        self.search_entry.pack(side=tk.LEFT, padx=(0, 8))
        self.search_entry.bind("<KeyRelease>", self.on_search_changed)

        clear_btn = tk.Button(
            filter_bar,
            text="Clear Filter",
            command=self.clear_filter,
            font=("Arial", 8),
            bg="#E2E8F0"
        )
        clear_btn.pack(side=tk.LEFT, padx=(0, 15))

        purge_btn = tk.Button(
            filter_bar,
            text="🧹 Clear Resolved Demo Incidents",
            command=self.purge_resolved_incidents,
            font=("Arial", 8, "bold"),
            bg="#FEE2E2",
            fg="#991B1B",
            activebackground="#FCA5A5"
        )
        purge_btn.pack(side=tk.RIGHT)
        
        # 3. Incident Table Container with Scrollbar
        table_container = tk.Frame(self)
        table_container.pack(fill=tk.BOTH, expand=True)

        columns = ("Incident ID", "Status", "Timestamp", "Severity", "Table", "Record ID")
        self.tree = ttk.Treeview(table_container, columns=columns, show="headings", height=8)
        
        col_widths = {
            "Incident ID": 130,
            "Status": 110,
            "Timestamp": 180,
            "Severity": 100,
            "Table": 130,
            "Record ID": 180
        }
        for col in columns:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=col_widths.get(col, 150), anchor=tk.CENTER)
        
        tree_scroll = ttk.Scrollbar(table_container, orient=tk.VERTICAL, command=self.tree.yview)
        self.tree.configure(yscrollcommand=tree_scroll.set)
        
        self.tree.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        tree_scroll.pack(side=tk.RIGHT, fill=tk.Y)
        
        # Tag styling for status badges
        self.tree.tag_configure("OPEN", foreground="#DC2626", font=("Arial", 9, "bold"))
        self.tree.tag_configure("RESOLVED", foreground="#16A34A", font=("Arial", 9, "bold"))
        self.tree.tag_configure("REVERTED", foreground="#16A34A", font=("Arial", 9, "bold"))

        self.tree.bind("<<TreeviewSelect>>", self.on_incident_select)
        
        # 4. Details & Proof Inspector Panel
        details_frame = tk.LabelFrame(
            self,
            text="Incident Forensic Evidence & Blockchain Proof Inspector",
            font=("Arial", 12, "bold"),
            padx=10,
            pady=8
        )
        details_frame.pack(fill=tk.BOTH, expand=True, pady=10)
        
        self.details_text = tk.Text(
            details_frame,
            height=11,
            state=tk.DISABLED,
            font=("Consolas", 10),
            bg="#f8fafc"
        )
        self.details_text.pack(fill=tk.BOTH, expand=True)
        
        # Action controls inside details frame
        action_bar = tk.Frame(details_frame, pady=6)
        action_bar.pack(fill=tk.X, side=tk.BOTTOM)

        self.revert_btn = tk.Button(
            action_bar,
            text="⚡ Revert to Last Valid State",
            command=self.confirm_and_revert,
            font=("Arial", 10, "bold"),
            bg="#D97706",
            fg="white",
            activebackground="#B45309",
            activeforeground="white",
            cursor="hand2",
            state=tk.DISABLED,
            padx=14,
            pady=6,
            relief=tk.RAISED
        )
        self.revert_btn.pack(side=tk.RIGHT)

        self.inspect_proof_btn = tk.Button(
            action_bar,
            text="🔍 Inspect Ledger Proof",
            command=self.inspect_ledger_proof_dialog,
            font=("Arial", 10),
            bg="#0284C7",
            fg="white",
            activebackground="#0369A1",
            activeforeground="white",
            cursor="hand2",
            padx=10,
            pady=6,
            relief=tk.RAISED
        )
        self.inspect_proof_btn.pack(side=tk.RIGHT, padx=(0, 10))

        self.revert_hint = tk.Label(
            action_bar,
            text="Select an OPEN incident to inspect evidence and enable rollback.",
            font=("Arial", 9, "italic"),
            fg="#64748B"
        )
        self.revert_hint.pack(side=tk.LEFT)

        # 5. Bottom Global Status Bar
        btn_frame = tk.Frame(self)
        btn_frame.pack(fill=tk.X)
        
        refresh_btn = tk.Button(
            btn_frame,
            text="Manual Refresh",
            command=self.manual_refresh,
            font=("Arial", 10),
            bg="#007BFF",
            fg="white",
            width=15
        )
        refresh_btn.pack(side=tk.RIGHT)
        
        self.status_lbl = tk.Label(btn_frame, text="Status: Connecting to Gateway...", fg="blue")
        self.status_lbl.pack(side=tk.LEFT)

    def on_filter_changed(self, event=None):
        self._status_filter = self.status_combo.get()
        self.render_tree_items()

    def on_search_changed(self, event=None):
        self._search_filter = self.search_entry.get().strip().lower()
        self.render_tree_items()

    def clear_filter(self):
        self.status_combo.set("ALL")
        self._status_filter = "ALL"
        self.search_entry.delete(0, tk.END)
        self._search_filter = ""
        self.render_tree_items()

    def purge_resolved_incidents(self):
        """Cleans up resolved demo incidents to declutter the SOC dashboard."""
        confirm = messagebox.askyesno(
            "Purge Resolved Incidents",
            "Are you sure you want to purge all RESOLVED incidents from the ledger/dashboard?"
        )
        if not confirm:
            return

        def _do_purge():
            try:
                requests.delete(f"{API_URL}/incidents?only_resolved=true", timeout=3.0)
                self.after(0, self.manual_refresh)
            except Exception as e:
                self.after(0, lambda: messagebox.showerror("Error", f"Failed to purge incidents: {e}"))

        threading.Thread(target=_do_purge, daemon=True).start()

    def manual_refresh(self):
        """Triggers immediate asynchronous refresh of incidents and telemetry."""
        threading.Thread(target=self._async_fetch_incidents, daemon=True).start()
        threading.Thread(target=self._async_fetch_ledger_telemetry, daemon=True).start()

    def start_background_polling(self):
        """Starts asynchronous periodic polling without blocking the Tkinter event loop."""
        self.manual_refresh()
        self._schedule_next_poll()

    def _schedule_next_poll(self):
        self.after(3000, self._poll_tick)

    def _poll_tick(self):
        if not self._is_fetching_incidents:
            threading.Thread(target=self._async_fetch_incidents, daemon=True).start()
        if not self._is_fetching_ledger:
            threading.Thread(target=self._async_fetch_ledger_telemetry, daemon=True).start()
        self._schedule_next_poll()

    def _async_fetch_ledger_telemetry(self):
        self._is_fetching_ledger = True
        try:
            res = requests.get(f"{API_URL}/trust/ledger/status", timeout=2.0)
            if res.status_code == 200:
                data = res.json()
                self.after(0, self._apply_ledger_telemetry, data)
            else:
                self.after(0, self._apply_ledger_telemetry, None)
        except Exception:
            self.after(0, self._apply_ledger_telemetry, None)
        finally:
            self._is_fetching_ledger = False

    def _apply_ledger_telemetry(self, data):
        if not data:
            self.ledger_status_lbl.config(
                text="LEDGER: SIMULATION [Offline Fallback]",
                fg="#D97706",
                bg="#FEF3C7"
            )
            return

        mode = data.get("mode", "OFFLINE_SIMULATION").upper()
        status = data.get("status", "").upper()
        channel = data.get("channel_id", "etp-channel")
        block_height = data.get("block_height", 0)

        if mode == "LIVE" and status == "ONLINE":
            self.ledger_status_lbl.config(
                text=f"LEDGER: LIVE [Channel: {channel} | Block: #{block_height}]",
                fg="#16A34A",
                bg="#DCFCE7"
            )
        else:
            self.ledger_status_lbl.config(
                text="LEDGER: SIMULATION [Offline Fallback]",
                fg="#D97706",
                bg="#FEF3C7"
            )

    def _async_fetch_incidents(self):
        self._is_fetching_incidents = True
        try:
            res = requests.get(f"{API_URL}/incidents", timeout=3.0)
            if res.status_code == 200:
                incidents = res.json()
                self.after(0, self._apply_incidents, incidents, None)
            else:
                self.after(0, self._apply_incidents, None, f"API Error {res.status_code}")
        except Exception as e:
            self.after(0, self._apply_incidents, None, "Disconnected (Is Uvicorn running on 8001?)")
        finally:
            self._is_fetching_incidents = False

    def _apply_incidents(self, incidents, error_msg):
        if error_msg:
            self.status_lbl.config(text=f"Status: {error_msg}", fg="red")
            return

        open_count = sum(1 for inc in incidents if inc.get("status", "OPEN").upper() == "OPEN")
        self.status_lbl.config(
            text=f"Status: Connected | {len(incidents)} Incidents Total ({open_count} OPEN)",
            fg="green"
        )
        self.incidents_data = {inc["incident_id"]: inc for inc in incidents}
        self.render_tree_items()

    def render_tree_items(self):
        """
        Renders treeview items sorted by timestamp descending (newest first).
        Filters by status and search text.
        """
        self._is_updating_tree = True
        try:
            # Sort incidents: newest first
            sorted_incidents = list(self.incidents_data.values())
            sorted_incidents.sort(
                key=lambda x: str(x.get("last_seen", x.get("timestamp", ""))),
                reverse=True
            )

            # Apply filters
            filtered = []
            for inc in sorted_incidents:
                st = inc.get("status", "OPEN").upper()
                if self._status_filter != "ALL" and st != self._status_filter:
                    continue

                if self._search_filter:
                    rec_id = str(inc.get("record_id", "")).lower()
                    tbl = str(inc.get("table", "")).lower()
                    iid = str(inc.get("incident_id", "")).lower()
                    if (self._search_filter not in rec_id and
                        self._search_filter not in tbl and
                        self._search_filter not in iid):
                        continue

                filtered.append(inc)

            # Update Treeview
            self.tree.delete(*self.tree.get_children())
            self.tree_item_map.clear()

            for inc in filtered:
                iid = inc.get("incident_id")
                status = inc.get("status", "OPEN").upper()
                status_badge = f"[{status}]"
                tag = status if status in ("OPEN", "RESOLVED", "REVERTED") else "OPEN"
                
                values = (
                    iid,
                    status_badge,
                    str(inc.get("timestamp", "")).split(".")[0],
                    inc.get("severity"),
                    inc.get("table"),
                    inc.get("record_id")
                )

                item_id = self.tree.insert("", tk.END, values=values, tags=(tag,))
                self.tree_item_map[iid] = item_id

                if iid == self._active_selected_iid:
                    self.tree.selection_set(item_id)
        finally:
            self._is_updating_tree = False

    def on_incident_select(self, event):
        """
        Triggered immediately when the user clicks an incident.
        Renders local forensic details instantly (< 1ms) without blocking the UI thread.
        """
        if self._is_updating_tree:
            return

        selected = self.tree.selection()
        if not selected:
            self._active_selected_iid = None
            self.revert_btn.config(state=tk.DISABLED)
            self.revert_hint.config(text="Select an OPEN incident to inspect evidence and enable rollback.", fg="#64748B")
            return

        incident_id = self.tree.item(selected[0])['values'][0]
        self._active_selected_iid = incident_id
        incident = self.incidents_data.get(incident_id)
        
        if not incident:
            self.revert_btn.config(state=tk.DISABLED)
            return

        status = incident.get("status", "OPEN").upper()
        if status == "OPEN":
            self.revert_btn.config(state=tk.NORMAL)
            self.revert_hint.config(
                text=f"Ready to remediate incident {incident_id} ({incident.get('table')}:{incident.get('record_id')}).",
                fg="#B45309"
            )
        else:
            self.revert_btn.config(state=tk.DISABLED)
            self.revert_hint.config(
                text=f"Incident {incident_id} is already {status}. No rollback required.",
                fg="#16A34A"
            )

        # 1. Render Local Forensic Evidence INSTANTLY (Zero lag)
        self.render_forensic_evidence(incident, status, proof_info=None, is_loading_proof=True)

        # 2. Check proof cache or fetch asynchronously
        target_rec = incident.get("record_id")
        if target_rec:
            if target_rec in self.proof_cache:
                self.render_forensic_evidence(incident, status, proof_info=self.proof_cache[target_rec], is_loading_proof=False)
            else:
                threading.Thread(
                    target=self._async_fetch_proof,
                    args=(incident_id, target_rec),
                    daemon=True
                ).start()

    def render_forensic_evidence(self, incident, status, proof_info=None, is_loading_proof=False):
        """Formats and displays forensic evidence immediately into the Text widget."""
        self.details_text.config(state=tk.NORMAL)
        self.details_text.delete(1.0, tk.END)
        
        evidence = f"INCIDENT ID: {incident['incident_id']}\n"
        evidence += f"STATUS:      {status}\n"
        evidence += f"TIMESTAMP:   {incident.get('timestamp')}\n"
        evidence += f"SEVERITY:    {incident.get('severity')}\n"
        evidence += f"TARGET ROW:  {incident.get('table')} (ID: {incident.get('record_id')})\n"
        if incident.get("resolved_at"):
            evidence += f"RESOLVED AT: {incident.get('resolved_at')}\n"
        evidence += "-"*60 + "\n"
        
        trusted = incident.get("expected_state") or incident.get("trusted_state")
        evidence += "TRUSTED STATE (FROM AUDIT / LEDGER BASELINE):\n"
        evidence += f"{json.dumps(trusted, indent=2)}\n\n"
        evidence += "ACTUAL COMPROMISED STATE (IN DATABASE):\n"
        evidence += f"{json.dumps(incident.get('current_state'), indent=2)}\n"

        # Hyperledger Fabric Proof details
        if proof_info:
            evidence += "\n" + "="*60 + "\n"
            evidence += "HYPERLEDGER FABRIC LEDGER PROOF:\n"
            evidence += f"  Ledger Source:      {proof_info.get('source', 'LEDGER').upper()}\n"
            evidence += f"  Channel ID:         {proof_info.get('channel_id', 'etp-channel')}\n"
            evidence += f"  Block Height:       #{proof_info.get('block_number', 1)}\n"
            evidence += f"  Fabric TxID:        {proof_info.get('tx_id', proof_info.get('transaction_id', 'N/A'))}\n"
            evidence += f"  Payload Digest:     {proof_info.get('hash', 'N/A')}\n"
            evidence += "="*60 + "\n"
        elif is_loading_proof:
            evidence += "\n" + "-"*60 + "\n"
            evidence += "HYPERLEDGER FABRIC PROOF: [Querying ledger in background...]\n"

        if incident.get("remediation"):
            evidence += "\n" + "-"*60 + "\nREMEDIATION AUDIT METADATA:\n"
            evidence += f"{json.dumps(incident['remediation'], indent=2)}\n"
        
        self.details_text.insert(tk.END, evidence)
        self.details_text.config(state=tk.DISABLED)

    def _async_fetch_proof(self, incident_id: str, target_rec: str):
        """Fetches proof from System A in background thread to never block UI."""
        try:
            proof_res = requests.get(f"{API_URL}/trust/proof/{target_rec}", timeout=2.0)
            if proof_res.status_code == 200:
                payload = proof_res.json()
                raw_proof = payload.get("proof", {})
                proof_data = {
                    "source": payload.get("source", "ledger"),
                    "channel_id": raw_proof.get("channel_id", "etp-channel"),
                    "block_number": raw_proof.get("block_number", 1),
                    "tx_id": raw_proof.get("tx_id", raw_proof.get("transaction_id", target_rec)),
                    "hash": raw_proof.get("hash", "N/A"),
                }
                self.proof_cache[target_rec] = proof_data
                self.after(0, self._apply_proof_result, incident_id, proof_data)
            else:
                self.proof_cache[target_rec] = None
                self.after(0, self._apply_proof_result, incident_id, None)
        except Exception:
            self.after(0, self._apply_proof_result, incident_id, None)

    def _apply_proof_result(self, incident_id: str, proof_info):
        if self._active_selected_iid == incident_id:
            incident = self.incidents_data.get(incident_id)
            if incident:
                status = incident.get("status", "OPEN").upper()
                self.render_forensic_evidence(incident, status, proof_info=proof_info, is_loading_proof=False)

    def inspect_ledger_proof_dialog(self):
        """Interactive dialog to inspect any Fabric proof by Transaction ID."""
        selected = self.tree.selection()
        default_tx = ""
        if selected:
            iid = self.tree.item(selected[0])['values'][0]
            inc = self.incidents_data.get(iid, {})
            default_tx = inc.get("record_id", "")

        tx_id = simpledialog.askstring(
            "Proof Inspector",
            "Enter Transaction ID / Record ID to query on Fabric ledger:",
            initialvalue=default_tx
        )
        if not tx_id:
            return

        threading.Thread(target=self._async_inspect_dialog, args=(tx_id.strip(),), daemon=True).start()

    def _async_inspect_dialog(self, tx_id: str):
        try:
            res = requests.get(f"{API_URL}/trust/proof/{tx_id}", timeout=3.0)
            if res.status_code == 200:
                data = res.json()
                proof = data.get("proof", {})
                source = data.get("source", "ledger")
                msg = (
                    f"HYPERLEDGER FABRIC PROOF FOUND\n\n"
                    f"Source:        {source.upper()}\n"
                    f"Channel:       {proof.get('channel_id', 'etp-channel')}\n"
                    f"Block Height:  #{proof.get('block_number', 1)}\n"
                    f"Fabric TxID:   {proof.get('tx_id', proof.get('transaction_id', tx_id))}\n"
                    f"Table:         {proof.get('table', 'audit_logs')}\n"
                    f"Hash:          {proof.get('hash')}\n"
                    f"Signature:     {proof.get('signature', '')[:30]}..."
                )
                self.after(0, lambda: messagebox.showinfo("Ledger Proof Inspector", msg))
            else:
                self.after(0, lambda: messagebox.showwarning("Proof Miss", f"No proof found for '{tx_id}' on ledger ({res.status_code})."))
        except Exception as e:
            self.after(0, lambda: messagebox.showerror("Query Error", f"Failed to contact ledger gateway: {e}"))

    def confirm_and_revert(self):
        selected = self.tree.selection()
        if not selected:
            return
            
        incident_id = self.tree.item(selected[0])['values'][0]
        incident = self.incidents_data.get(incident_id)
        if not incident:
            return

        target_record_id = incident.get("record_id", "UNKNOWN")
        confirm = messagebox.askyesno(
            "Confirm Incident Remediation",
            f"Are you sure you want to revert {target_record_id} to the trusted snapshot?"
        )
        if not confirm:
            return

        self.revert_btn.config(state=tk.DISABLED, text="⏳ Reverting...")
        threading.Thread(target=self._async_revert, args=(incident_id,), daemon=True).start()

    def _async_revert(self, incident_id: str):
        try:
            res = requests.post(f"{API_URL}/incidents/{incident_id}/revert", timeout=5.0)
            if res.status_code == 200:
                self.after(0, self._on_revert_success, incident_id)
            else:
                err_detail = res.text
                try:
                    err_detail = res.json().get("detail", res.text)
                except Exception:
                    pass
                self.after(0, lambda: messagebox.showerror("Remediation Error", f"Gateway error ({res.status_code}): {err_detail}"))
                self.after(0, lambda: self.revert_btn.config(state=tk.NORMAL, text="⚡ Revert to Last Valid State"))
        except Exception as e:
            self.after(0, lambda: messagebox.showerror("Connection Error", f"Failed to contact gateway: {str(e)}"))
            self.after(0, lambda: self.revert_btn.config(state=tk.NORMAL, text="⚡ Revert to Last Valid State"))

    def _on_revert_success(self, incident_id: str):
        self.revert_btn.config(state=tk.DISABLED, text="⚡ Revert to Last Valid State")
        messagebox.showinfo("Success", "Record successfully reverted to trusted baseline!")
        
        if incident_id in self.incidents_data:
            self.incidents_data[incident_id]["status"] = "RESOLVED"
            if self._active_selected_iid == incident_id:
                self.on_incident_select(None)
                
        self.manual_refresh()

if __name__ == "__main__":
    app = AdminDashboard()
    app.mainloop()
