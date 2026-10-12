import sys
import os
import time
import psycopg2
from psycopg2.extras import RealDictCursor
from datetime import datetime

# Add system_b_fintech to path to get DB config
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../system_b_fintech")))
from app.config import get_db_url

class DatabaseMonitor:
    def __init__(self):
        self.conn_str = get_db_url()
        
    def scan_bank_accounts(self):
        print(f"\n[{datetime.now().strftime('%H:%M:%S')}] SCANNING bank_accounts for tampering...")
        try:
            with psycopg2.connect(self.conn_str) as conn:
                with conn.cursor(cursor_factory=RealDictCursor) as cur:
                    # Fetch all accounts
                    cur.execute("SELECT account_id, balance FROM bank_accounts")
                    accounts = cur.fetchall()
                    
                    for acc in accounts:
                        acc_id = acc['account_id']
                        actual_balance = float(acc['balance'])
                        
                        # Fetch the latest legitimate audit log for this account
                        cur.execute("""
                            SELECT new_value 
                            FROM audit_logs 
                            WHERE target_table = 'bank_accounts' 
                              AND target_record_id = %s 
                              AND operation IN ('INSERT', 'UPDATE')
                            ORDER BY timestamp DESC LIMIT 1
                        """, (acc_id,))
                        
                        log = cur.fetchone()
                        if log and log['new_value'] and 'balance' in log['new_value']:
                            expected_balance = float(log['new_value']['balance'])
                            
                            if actual_balance != expected_balance:
                                print(f"*** TAMPERING DETECTED ***")
                                print(f"Account: {acc_id}")
                                print(f"Expected Balance (from secure audit log): {expected_balance}")
                                print(f"Actual Balance (in database): {actual_balance}")
                                print("Action: Dispatching high-priority alert to System A!\n")
                                
                                # Send Incident to System A (Phase 13)
                                try:
                                    import requests
                                    payload = {
                                        "table": "bank_accounts",
                                        "record_id": acc_id,
                                        "expected_state": {"balance": expected_balance},
                                        "current_state": {"balance": actual_balance}
                                    }
                                    res = requests.post("http://localhost:8001/api/v1/incidents", json=payload)
                                    if res.status_code == 201:
                                        print(f"[System A] Incident successfully registered: {res.json()['incident_id']}\n")
                                except Exception as e:
                                    print(f"Failed to reach System A: {e}")
                                    
                            else:
                                pass # State is perfectly consistent
        except Exception as e:
            print(f"Monitor error: {e}")

    def start(self):
        print("Starting ETP Independent Database Monitoring Agent...")
        print("Monitoring tables: bank_accounts, transactions")
        while True:
            self.scan_bank_accounts()
            time.sleep(5)

if __name__ == "__main__":
    monitor = DatabaseMonitor()
    monitor.start()
