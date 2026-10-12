from app.db.connection import DatabaseAdapter
from app.utils.audit_logger import AuditLogger
import uuid

class AccountController:
    def __init__(self):
        self.db = DatabaseAdapter()
        self.audit = AuditLogger()

    def seed_test_accounts(self):
        with self.db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT count(*) FROM bank_accounts WHERE account_id IN ('ACC1023', 'ACC2045')")
                if cur.fetchone()[0] == 2:
                    return # already seeded
                
                cur.execute("INSERT INTO roles (role_id, role_name) VALUES ('R1', 'Customer') ON CONFLICT DO NOTHING;")
                user_id1 = str(uuid.uuid4())
                user_id2 = str(uuid.uuid4())
                cur.execute("INSERT INTO users (user_id, username, password_hash, role_id) VALUES (%s, 'alice', 'hash', 'R1') ON CONFLICT DO NOTHING;", (user_id1,))
                cur.execute("INSERT INTO users (user_id, username, password_hash, role_id) VALUES (%s, 'bob', 'hash', 'R1') ON CONFLICT DO NOTHING;", (user_id2,))
                
                cur.execute("INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance) VALUES ('ACC1023', %s, 'SAVINGS', 'TrustBank', 'TB001', 10000.0000) ON CONFLICT DO NOTHING;", (user_id1,))
                cur.execute("INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance) VALUES ('ACC2045', %s, 'SAVINGS', 'TrustBank', 'TB001', 0.0000) ON CONFLICT DO NOTHING;", (user_id2,))
                conn.commit()

    def get_balance(self, account_id):
        with self.db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT balance FROM bank_accounts WHERE account_id = %s", (account_id,))
                res = cur.fetchone()
                return float(res[0]) if res else 0.0

    def transfer_funds(self, from_account, to_account, amount):
        amount = float(amount)
        if amount <= 0:
            raise ValueError("Transfer amount must be positive.")
            
        with self.db.get_connection() as conn:
            with conn.cursor() as cur:
                # Row-level locking to prevent race conditions
                accs = sorted([from_account, to_account])
                cur.execute("SELECT account_id, balance, user_id FROM bank_accounts WHERE account_id IN %s FOR UPDATE", (tuple(accs),))
                rows = cur.fetchall()
                if len(rows) != 2:
                    raise ValueError("One or both accounts do not exist.")
                
                balances = {row[0]: float(row[1]) for row in rows}
                user_ids = {row[0]: row[2] for row in rows}
                
                if balances[from_account] < amount:
                    raise ValueError("Insufficient funds.")
                
                new_bal_from = balances[from_account] - amount
                new_bal_to = balances[to_account] + amount
                
                # Perform updates
                cur.execute("UPDATE bank_accounts SET balance = %s WHERE account_id = %s", (new_bal_from, from_account))
                cur.execute("UPDATE bank_accounts SET balance = %s WHERE account_id = %s", (new_bal_to, to_account))
                
                # Record transaction
                tx_id = "TX-" + str(uuid.uuid4())[:8].upper()
                cur.execute(
                    "INSERT INTO transactions (transaction_id, sender_account_id, receiver_account_id, amount, transaction_type, status) VALUES (%s, %s, %s, %s, 'TRANSFER', 'COMPLETED')",
                    (tx_id, from_account, to_account, amount)
                )
                conn.commit()
                
        # Audit Logs
        session_id = "SESS-MOCK-101" # Hardcoded for now
        
        self.audit.log_event(
            user_id=user_ids[from_account],
            session_id=session_id,
            operation="UPDATE",
            target_table="bank_accounts",
            target_record_id=from_account,
            old_value={"balance": balances[from_account]},
            new_value={"balance": new_bal_from}
        )
        
        self.audit.log_event(
            user_id=user_ids[to_account],
            session_id=session_id,
            operation="UPDATE",
            target_table="bank_accounts",
            target_record_id=to_account,
            old_value={"balance": balances[to_account]},
            new_value={"balance": new_bal_to}
        )
        
        self.audit.log_event(
            user_id=user_ids[from_account],
            session_id=session_id,
            operation="INSERT",
            target_table="transactions",
            target_record_id=tx_id,
            old_value=None,
            new_value={"amount": amount, "type": "TRANSFER", "status": "COMPLETED"}
        )
        
        return tx_id
