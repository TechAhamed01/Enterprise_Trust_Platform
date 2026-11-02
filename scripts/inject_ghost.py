import sys
import argparse
import psycopg2

def get_connection():
    return psycopg2.connect(
        host="localhost",
        port=5433,
        dbname="etp_db",
        user="etp_admin",
        password="etp_admin_password"
    )

def insert_ghost_account(account_id: str, balance: float):
    conn = get_connection()
    cur = conn.cursor()
    
    # 1. Fetch an existing user_id
    cur.execute("SELECT user_id FROM users LIMIT 1;")
    user_row = cur.fetchone()
    if not user_row:
        print("[-] Error: No users found in database.")
        conn.close()
        return
    user_id = user_row[0]

    # 2. Check if account already exists
    cur.execute("SELECT account_id FROM bank_accounts WHERE account_id = %s;", (account_id,))
    if cur.fetchone():
        print(f"[!] Warning: Account '{account_id}' already exists in database. Updating balance to ${balance:,.2f}...")
        cur.execute("UPDATE bank_accounts SET balance = %s WHERE account_id = %s;", (balance, account_id))
    else:
        # Insert ghost account without any audit log entry or cryptographic proof
        cur.execute(
            """
            INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance, status)
            VALUES (%s, %s, 'SAVINGS', 'TrustBank', 'TRST0001', %s, 'ACTIVE');
            """,
            (account_id, user_id, balance)
        )
    conn.commit()
    conn.close()
    print(f">>> [ATTACK EXECUTED] Ghost account '{account_id}' inserted with balance ${balance:,.2f} (NO cryptographic proof in System A)!")

def clean_ghost_account(account_id: str):
    conn = get_connection()
    cur = conn.cursor()
    cur.execute("DELETE FROM bank_accounts WHERE account_id = %s;", (account_id,))
    rows_deleted = cur.rowcount
    conn.commit()
    conn.close()
    if rows_deleted > 0:
        print(f">>> [CLEANUP COMPLETE] Ghost test account '{account_id}' deleted from database.")
    else:
        print(f"[-] No ghost account found with account_id = '{account_id}'.")

def main():
    parser = argparse.ArgumentParser(description="ETP Ghost Record Injection & Cleanup Tool (Phase 18)")
    parser.add_argument("action", choices=["insert", "clean"], help="'insert' a ghost record or 'clean' it up")
    parser.add_argument("account_id", nargs="?", default="ACC-GHOST-777", help="Ghost account ID (default: ACC-GHOST-777)")
    parser.add_argument("balance", nargs="?", type=float, default=75000.00, help="Initial balance (default: 75000.00)")

    args = parser.parse_args()

    if args.action == "insert":
        insert_ghost_account(args.account_id, args.balance)
    elif args.action == "clean":
        clean_ghost_account(args.account_id)

if __name__ == "__main__":
    main()
