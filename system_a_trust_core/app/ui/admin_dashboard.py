import tkinter as tk
from tkinter import ttk, messagebox
import requests
import json

API_URL = "http://localhost:8001/api/v1"

class AdminDashboard(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("System A: Enterprise Trust Platform - Security Operations Center")
        self.geometry("1000x600")
        self.configure(padx=20, pady=20)
        
        self.setup_ui()
        self.poll_incidents()

    def setup_ui(self):
        # Header
        header = tk.Label(self, text="🚨 Active Security Incidents (TAMPERING DETECTED)", font=("Arial", 18, "bold"), fg="red")
        header.pack(pady=(0, 20))
        
        # Incident Table
        columns = ("Incident ID", "Timestamp", "Severity", "Table", "Record ID")
        self.tree = ttk.Treeview(self, columns=columns, show="headings", height=10)
        
        for col in columns:
            self.tree.heading(col, text=col)
            self.tree.column(col, width=180, anchor=tk.CENTER)
        
        self.tree.pack(fill=tk.BOTH, expand=True)
        self.tree.bind("<<TreeviewSelect>>", self.on_incident_select)
        
        # Details Panel
        details_frame = tk.LabelFrame(self, text="Incident Forensic Evidence", font=("Arial", 12, "bold"), padx=10, pady=10)
        details_frame.pack(fill=tk.BOTH, expand=True, pady=20)
        
        self.details_text = tk.Text(details_frame, height=10, state=tk.DISABLED, font=("Consolas", 11), bg="#f0f0f0")
        self.details_text.pack(fill=tk.BOTH, expand=True)
        
        # Action Buttons
        btn_frame = tk.Frame(self)
        btn_frame.pack(fill=tk.X)
        
        refresh_btn = tk.Button(btn_frame, text="Manual Refresh", command=self.fetch_incidents, font=("Arial", 10), bg="#007BFF", fg="white", width=15)
        refresh_btn.pack(side=tk.RIGHT)
        
        self.status_lbl = tk.Label(btn_frame, text="Status: Connecting to Gateway...", fg="blue")
        self.status_lbl.pack(side=tk.LEFT)

    def fetch_incidents(self):
        try:
            res = requests.get(f"{API_URL}/incidents")
            if res.status_code == 200:
                self.status_lbl.config(text="Status: Connected | Auto-Refreshing", fg="green")
                incidents = res.json()
                self.update_tree(incidents)
                # Save data for detail view
                self.incidents_data = {inc["incident_id"]: inc for inc in incidents}
            else:
                self.status_lbl.config(text=f"Status: API Error {res.status_code}", fg="red")
        except Exception as e:
            self.status_lbl.config(text="Status: Disconnected (Is Uvicorn running?)", fg="red")

    def update_tree(self, incidents):
        # Keep track of selected item to reselect it
        selected = self.tree.selection()
        selected_iid = self.tree.item(selected[0])['values'][0] if selected else None

        self.tree.delete(*self.tree.get_children())
        for inc in incidents:
            item = self.tree.insert("", tk.END, values=(
                inc.get("incident_id"),
                inc.get("timestamp", "").split(".")[0],
                inc.get("severity"),
                inc.get("table"),
                inc.get("record_id")
            ))
            if inc.get("incident_id") == selected_iid:
                self.tree.selection_set(item)

    def on_incident_select(self, event):
        selected = self.tree.selection()
        if not selected:
            return
            
        incident_id = self.tree.item(selected[0])['values'][0]
        incident = self.incidents_data.get(incident_id)
        
        if incident:
            self.details_text.config(state=tk.NORMAL)
            self.details_text.delete(1.0, tk.END)
            
            evidence = f"INCIDENT ID: {incident['incident_id']}\n"
            evidence += f"TIMESTAMP:   {incident['timestamp']}\n"
            evidence += f"SEVERITY:    {incident['severity']}\n"
            evidence += f"TARGET ROW:  {incident['table']} (ID: {incident['record_id']})\n"
            evidence += "-"*50 + "\n"
            evidence += f"TRUSTED STATE (FROM BLOCKCHAIN / REDIS):\n"
            evidence += f"{json.dumps(incident['expected_state'], indent=2)}\n\n"
            evidence += f"ACTUAL COMPROMISED STATE (IN DATABASE):\n"
            evidence += f"{json.dumps(incident['current_state'], indent=2)}\n"
            
            self.details_text.insert(tk.END, evidence)
            self.details_text.config(state=tk.DISABLED)

    def poll_incidents(self):
        self.fetch_incidents()
        self.after(3000, self.poll_incidents) # Poll every 3 seconds

if __name__ == "__main__":
    app = AdminDashboard()
    app.mainloop()
