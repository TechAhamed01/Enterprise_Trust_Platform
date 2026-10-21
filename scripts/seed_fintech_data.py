import sys
import os
import uuid
import json
import logging
from datetime import datetime, date, timezone
import psycopg2
from psycopg2.extras import RealDictCursor

# Ensure system_b_fintech and sdk_python are in sys.path
root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(root_dir, "system_b_fintech"))
sys.path.insert(0, os.path.join(root_dir, "sdk_python"))

from app.config import get_db_url
from app.utils.password_security import PasswordSecurity
from etp_sdk.hasher import Hasher

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("ETP_SeedEngine")

def check_environment_guard():
    """
    Prevents synthetic demo data seeding in production or staging environments.
    Aborts immediately if APP_ENV indicates production, prod, live, or staging.
    """
    env = os.environ.get("APP_ENV", "development").strip().lower()
    if env in ("production", "prod", "live", "staging"):
        raise RuntimeError(
            f"CRITICAL SAFETY VIOLATION: Seeding synthetic demo data is strictly prohibited in '{env}' environment (APP_ENV={env})."
        )

def get_demo_credentials() -> dict:
    """
    Retrieves synthetic development/demo credentials for each role tier.
    Supports environment variable overrides. Distinct passwords per role tier
    prevent administrative credentials from sharing secrets with customer accounts.
    """
    return {
        "admin": os.environ.get("ETP_DEMO_ADMIN_PASSWORD", "DemoAdmin2026!#"),
        "ops": os.environ.get("ETP_DEMO_OPS_PASSWORD", "DemoOps2026!#"),
        "compliance": os.environ.get("ETP_DEMO_COMPLIANCE_PASSWORD", "DemoAnalyst2026!#"),
        "customer": os.environ.get("ETP_DEMO_CUSTOMER_PASSWORD", "DemoCustomer2026!#"),
    }

def get_deterministic_uuid(name: str) -> str:
    """Generates a stable, repeatable UUID for synthetic seed personas."""
    return str(uuid.uuid5(uuid.NAMESPACE_DNS, f"etp.fintech.{name}"))

def seed_database():
    """
    Executes an idempotent, transaction-safe seed of all 16 FinTech module entities.
    Preserves existing records, financial balances, and transaction history.
    """
    check_environment_guard()
    logger.info("Starting repeatable synthetic FinTech database seeding...")
    
    conn = psycopg2.connect(get_db_url())
    inserted_counts = {
        "roles": 0, "users": 0, "user_profiles": 0, "kyc_records": 0,
        "bank_accounts": 0, "wallets": 0, "beneficiaries": 0, "cards": 0,
        "loans": 0, "investments": 0, "sip_records": 0, "bill_payments": 0,
        "notifications": 0, "budgets": 0, "support_tickets": 0, "fraud_alerts": 0
    }

    try:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            # ----------------------------------------------------------------
            # 1. ROLES & PERMISSIONS
            # ----------------------------------------------------------------
            roles_data = [
                {
                    "role_id": "R1",
                    "role_name": "Customer",
                    "permissions": [
                        "profile:read:own", "profile:update:own",
                        "account:read:own", "wallet:read:own",
                        "transfer:create:own", "card:read:own", "card:update:own",
                        "loan:read:own", "loan:apply:own",
                        "investment:read:own", "investment:transact:own",
                        "bill:read:own", "bill:pay:own",
                        "notification:read:own", "support:create:own"
                    ]
                },
                {
                    "role_id": "ROLE_OPERATIONS",
                    "role_name": "Operations",
                    "permissions": [
                        "profile:read:all", "kyc:verify", "support:manage",
                        "reports:read", "account:freeze"
                    ]
                },
                {
                    "role_id": "ROLE_ADMIN",
                    "role_name": "Administrator",
                    "permissions": [
                        "admin:all", "user:manage", "role:manage",
                        "audit:read", "system:config"
                    ]
                },
                {
                    "role_id": "ROLE_COMPLIANCE",
                    "role_name": "Compliance",
                    "permissions": [
                        "aml:read", "aml:triage", "transaction:read:all",
                        "reports:audit", "fraud:investigate"
                    ]
                }
            ]

            for r in roles_data:
                cur.execute("SELECT role_id FROM roles WHERE role_id = %s;", (r["role_id"],))
                existing_role = cur.fetchone()
                if not existing_role:
                    cur.execute(
                        "INSERT INTO roles (role_id, role_name, permissions) VALUES (%s, %s, %s);",
                        (r["role_id"], r["role_name"], json.dumps(r["permissions"]))
                    )
                    inserted_counts["roles"] += 1
                else:
                    # Update permissions without modifying role_id or name
                    cur.execute(
                        "UPDATE roles SET permissions = %s WHERE role_id = %s AND (permissions IS NULL OR permissions::text != %s);",
                        (json.dumps(r["permissions"]), r["role_id"], json.dumps(r["permissions"]))
                    )

            # ----------------------------------------------------------------
            # 2. USERS & CREDENTIALS
            # ----------------------------------------------------------------
            # Check existing alice and bob to preserve their UUIDs
            cur.execute("SELECT user_id, username, password_hash FROM users WHERE username IN ('alice', 'bob');")
            existing_users = {row["username"]: row for row in cur.fetchall()}

            alice_uuid = str(existing_users["alice"]["user_id"]) if "alice" in existing_users else get_deterministic_uuid("alice")
            bob_uuid = str(existing_users["bob"]["user_id"]) if "bob" in existing_users else get_deterministic_uuid("bob")
            admin_uuid = get_deterministic_uuid("admin")
            analyst_uuid = get_deterministic_uuid("analyst")
            ops_uuid = get_deterministic_uuid("ops_sarah")
            charlie_uuid = get_deterministic_uuid("charlie")
            david_uuid = get_deterministic_uuid("david_flagged")

            demo_creds = get_demo_credentials()
            users_data = [
                {"user_id": alice_uuid, "username": "alice", "role_id": "R1", "password": demo_creds["customer"]},
                {"user_id": bob_uuid, "username": "bob", "role_id": "R1", "password": demo_creds["customer"]},
                {"user_id": admin_uuid, "username": "admin", "role_id": "ROLE_ADMIN", "password": demo_creds["admin"]},
                {"user_id": analyst_uuid, "username": "analyst", "role_id": "ROLE_COMPLIANCE", "password": demo_creds["compliance"]},
                {"user_id": ops_uuid, "username": "ops_sarah", "role_id": "ROLE_OPERATIONS", "password": demo_creds["ops"]},
                {"user_id": charlie_uuid, "username": "charlie", "role_id": "R1", "password": demo_creds["customer"]},
                {"user_id": david_uuid, "username": "david_flagged", "role_id": "R1", "password": demo_creds["customer"]}
            ]

            for u in users_data:
                cur.execute("SELECT user_id, password_hash FROM users WHERE username = %s;", (u["username"],))
                u_row = cur.fetchone()
                if not u_row:
                    pwd_hash = PasswordSecurity.hash_password(u["password"])
                    cur.execute(
                        "INSERT INTO users (user_id, username, password_hash, role_id, status) VALUES (%s, %s, %s, %s, 'ACTIVE');",
                        (u["user_id"], u["username"], pwd_hash, u["role_id"])
                    )
                    inserted_counts["users"] += 1
                else:
                    # If existing password_hash is legacy placeholder 'hash' or needs synchronization to role-tiered password:
                    if u_row["password_hash"] == "hash" or not PasswordSecurity.verify_password(u["password"], u_row["password_hash"]):
                        pwd_hash = PasswordSecurity.hash_password(u["password"])
                        cur.execute("UPDATE users SET password_hash = %s WHERE user_id = %s;", (pwd_hash, u_row["user_id"]))
                        logger.info(f"Synchronized credentials for synthetic demo persona '{u['username']}' to role-tier PBKDF2 hash.")

            # ----------------------------------------------------------------
            # 3. USER PROFILES
            # ----------------------------------------------------------------
            profiles_data = [
                {"user_id": alice_uuid, "full_name": "Alice Vance", "email": "alice.vance@etp-fintech.example", "phone": "+1-555-0101", "address": "742 Evergreen Terrace, Springfield"},
                {"user_id": bob_uuid, "full_name": "Bob Vance", "email": "bob.vance@etp-fintech.example", "phone": "+1-555-0102", "address": "1725 Slough Avenue, Scranton, PA"},
                {"user_id": admin_uuid, "full_name": "System Administrator", "email": "admin@etp-trust.internal", "phone": "+1-555-0100", "address": "ETP Security Headquarters, Floor 14"},
                {"user_id": analyst_uuid, "full_name": "Compliance Analyst", "email": "analyst@etp-trust.internal", "phone": "+1-555-0103", "address": "SOC Operations Center, Suite B"},
                {"user_id": ops_uuid, "full_name": "Sarah Operations Specialist", "email": "sarah.ops@etp-trust.internal", "phone": "+1-555-0104", "address": "Customer Support Operations Hub"},
                {"user_id": charlie_uuid, "full_name": "Charlie Brown", "email": "charlie.brown@etp-fintech.example", "phone": "+1-555-0105", "address": "123 Peanuts Way, Minneapolis, MN"},
                {"user_id": david_uuid, "full_name": "David Flagged (AML Test)", "email": "david.flagged@etp-fintech.example", "phone": "+1-555-0106", "address": "404 Velocity Street, New York, NY"}
            ]

            for p in profiles_data:
                cur.execute("SELECT profile_id FROM user_profiles WHERE user_id = %s;", (p["user_id"],))
                if not cur.fetchone():
                    p_id = get_deterministic_uuid(f"profile.{p['user_id']}")
                    cur.execute(
                        "INSERT INTO user_profiles (profile_id, user_id, full_name, email, phone_number, address) VALUES (%s, %s, %s, %s, %s, %s);",
                        (p_id, p["user_id"], p["full_name"], p["email"], p["phone"], p["address"])
                    )
                    inserted_counts["user_profiles"] += 1

            # ----------------------------------------------------------------
            # 4. KYC RECORDS
            # ----------------------------------------------------------------
            kyc_data = [
                {"user_id": alice_uuid, "doc_type": "PASSPORT", "doc_num": "P12345678A", "status": "VERIFIED"},
                {"user_id": bob_uuid, "doc_type": "NATIONAL_ID", "doc_num": "NID98765432B", "status": "VERIFIED"},
                {"user_id": charlie_uuid, "doc_type": "DRIVING_LICENSE", "doc_num": "DL55443322C", "status": "PENDING"},
                {"user_id": david_uuid, "doc_type": "PASSPORT", "doc_num": "P99887766D", "status": "VERIFIED"}
            ]

            for k in kyc_data:
                cur.execute("SELECT kyc_id FROM kyc_records WHERE user_id = %s;", (k["user_id"],))
                if not cur.fetchone():
                    k_id = get_deterministic_uuid(f"kyc.{k['user_id']}")
                    verified_at = datetime.now(timezone.utc) if k["status"] == "VERIFIED" else None
                    cur.execute(
                        "INSERT INTO kyc_records (kyc_id, user_id, document_type, document_number, status, verified_at) VALUES (%s, %s, %s, %s, %s, %s);",
                        (k_id, k["user_id"], k["doc_type"], k["doc_num"], k["status"], verified_at)
                    )
                    inserted_counts["kyc_records"] += 1

            # ----------------------------------------------------------------
            # 5. BANK ACCOUNTS
            # ----------------------------------------------------------------
            accounts_data = [
                {"account_id": "ACC1023", "user_id": alice_uuid, "type": "SAVINGS", "bank": "TrustBank", "ifsc": "TB001", "balance": 10000.00},
                {"account_id": "ACC1024", "user_id": alice_uuid, "type": "CURRENT", "bank": "TrustBank", "ifsc": "TB001", "balance": 25000.00},
                {"account_id": "ACC2045", "user_id": bob_uuid, "type": "SAVINGS", "bank": "TrustBank", "ifsc": "TB001", "balance": 5000.00},
                {"account_id": "ACC3001", "user_id": charlie_uuid, "type": "SAVINGS", "bank": "TrustBank", "ifsc": "TB001", "balance": 250.00},
                {"account_id": "ACC4001", "user_id": david_uuid, "type": "CURRENT", "bank": "TrustBank", "ifsc": "TB001", "balance": 75000.00}
            ]

            for a in accounts_data:
                cur.execute("SELECT account_id FROM bank_accounts WHERE account_id = %s;", (a["account_id"],))
                if not cur.fetchone():
                    cur.execute(
                        "INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance, status) VALUES (%s, %s, %s, %s, %s, %s, 'ACTIVE');",
                        (a["account_id"], a["user_id"], a["type"], a["bank"], a["ifsc"], a["balance"])
                    )
                    inserted_counts["bank_accounts"] += 1

            # ----------------------------------------------------------------
            # 6. WALLETS
            # ----------------------------------------------------------------
            wallets_data = [
                {"wallet_id": "WLT-ALICE-01", "user_id": alice_uuid, "balance": 450.00},
                {"wallet_id": "WLT-BOB-01", "user_id": bob_uuid, "balance": 120.00},
                {"wallet_id": "WLT-CHARLIE-01", "user_id": charlie_uuid, "balance": 0.00},
                {"wallet_id": "WLT-DAVID-01", "user_id": david_uuid, "balance": 1500.00}
            ]

            for w in wallets_data:
                cur.execute("SELECT wallet_id FROM wallets WHERE wallet_id = %s;", (w["wallet_id"],))
                if not cur.fetchone():
                    cur.execute(
                        "INSERT INTO wallets (wallet_id, user_id, balance, status) VALUES (%s, %s, %s, 'ACTIVE');",
                        (w["wallet_id"], w["user_id"], w["balance"])
                    )
                    inserted_counts["wallets"] += 1

            # ----------------------------------------------------------------
            # 7. BENEFICIARIES
            # ----------------------------------------------------------------
            beneficiaries_data = [
                {"user_id": alice_uuid, "acc_id": "ACC2045", "name": "Bob Vance", "ifsc": "TB001"},
                {"user_id": bob_uuid, "acc_id": "ACC1023", "name": "Alice Vance", "ifsc": "TB001"},
                {"user_id": david_uuid, "acc_id": "ACC9999", "name": "Offshore Merchant Holdings", "ifsc": "OFF009"}
            ]

            for b in beneficiaries_data:
                cur.execute("SELECT beneficiary_id FROM beneficiaries WHERE user_id = %s AND beneficiary_account_id = %s;", (b["user_id"], b["acc_id"]))
                if not cur.fetchone():
                    b_id = get_deterministic_uuid(f"bene.{b['user_id']}.{b['acc_id']}")
                    cur.execute(
                        "INSERT INTO beneficiaries (beneficiary_id, user_id, beneficiary_account_id, beneficiary_name, ifsc_code, status) VALUES (%s, %s, %s, %s, %s, 'ACTIVE');",
                        (b_id, b["user_id"], b["acc_id"], b["name"], b["ifsc"])
                    )
                    inserted_counts["beneficiaries"] += 1

            # ----------------------------------------------------------------
            # 8. CARDS (Zero plaintext PAN, CVV, or PIN)
            # ----------------------------------------------------------------
            cards_data = [
                {"card_id": "CRD-ALICE-01", "user_id": alice_uuid, "pan": "4000123456784421", "type": "DEBIT", "last4": "4421", "network": "VISA", "expiry": "2028-12-31"},
                {"card_id": "CRD-BOB-01", "user_id": bob_uuid, "pan": "5500876543218890", "type": "DEBIT", "last4": "8890", "network": "MASTERCARD", "expiry": "2027-06-30"},
                {"card_id": "CRD-DAVID-01", "user_id": david_uuid, "pan": "4111222233331122", "type": "CREDIT", "last4": "1122", "network": "VISA", "expiry": "2029-01-31"}
            ]

            for c in cards_data:
                cur.execute("SELECT card_id FROM cards WHERE card_id = %s;", (c["card_id"],))
                if not cur.fetchone():
                    pan_hash = Hasher.hash_sha256(c["pan"])
                    cur.execute(
                        "INSERT INTO cards (card_id, user_id, card_number_hash, card_type, expiry_date, status, card_last4, card_network) VALUES (%s, %s, %s, %s, %s, 'ACTIVE', %s, %s);",
                        (c["card_id"], c["user_id"], pan_hash, c["type"], c["expiry"], c["last4"], c["network"])
                    )
                    inserted_counts["cards"] += 1

            # ----------------------------------------------------------------
            # 9. LOANS
            # ----------------------------------------------------------------
            loans_data = [
                {"loan_id": "LN-ALICE-01", "user_id": alice_uuid, "amount": 10000.00, "balance": 7200.00, "rate": 8.50, "status": "ACTIVE"},
                {"loan_id": "LN-BOB-01", "user_id": bob_uuid, "amount": 5000.00, "balance": 4800.00, "rate": 9.25, "status": "ACTIVE"}
            ]

            for l in loans_data:
                cur.execute("SELECT loan_id FROM loans WHERE loan_id = %s;", (l["loan_id"],))
                if not cur.fetchone():
                    cur.execute(
                        "INSERT INTO loans (loan_id, user_id, loan_amount, outstanding_balance, interest_rate, status) VALUES (%s, %s, %s, %s, %s, %s);",
                        (l["loan_id"], l["user_id"], l["amount"], l["balance"], l["rate"], l["status"])
                    )
                    inserted_counts["loans"] += 1

            # ----------------------------------------------------------------
            # 10. INVESTMENTS & SIP RECORDS
            # ----------------------------------------------------------------
            investments_data = [
                {"investment_id": "INV-ALICE-01", "user_id": alice_uuid, "fund": "Alpha Bluechip Growth Fund", "units": 120.00, "nav": 42.50, "val": 5100.00},
                {"investment_id": "INV-ALICE-02", "user_id": alice_uuid, "fund": "Global Sovereign Bond ETF", "units": 50.00, "nav": 98.20, "val": 4910.00}
            ]

            for inv in investments_data:
                cur.execute("SELECT investment_id FROM investments WHERE investment_id = %s;", (inv["investment_id"],))
                if not cur.fetchone():
                    cur.execute(
                        "INSERT INTO investments (investment_id, user_id, fund_name, units, nav, current_value, status) VALUES (%s, %s, %s, %s, %s, %s, 'ACTIVE');",
                        (inv["investment_id"], inv["user_id"], inv["fund"], inv["units"], inv["nav"], inv["val"])
                    )
                    inserted_counts["investments"] += 1

            # SIP Record for INV-ALICE-01
            cur.execute("SELECT sip_id FROM sip_records WHERE sip_id = 'SIP-ALICE-01';")
            if not cur.fetchone():
                cur.execute(
                    "INSERT INTO sip_records (sip_id, investment_id, installment_amount, frequency, next_due_date, status) VALUES ('SIP-ALICE-01', 'INV-ALICE-01', 500.00, 'MONTHLY', '2026-11-01', 'ACTIVE');"
                )
                inserted_counts["sip_records"] += 1

            # ----------------------------------------------------------------
            # 11. BILL PAYMENTS
            # ----------------------------------------------------------------
            bills_data = [
                {"bill_id": "BILL-BOB-01", "user_id": bob_uuid, "biller": "City Power & Light", "amount": 145.50, "due": "2026-11-05", "status": "PENDING", "paid_at": None},
                {"bill_id": "BILL-BOB-02", "user_id": bob_uuid, "biller": "Metro Water Services", "amount": 42.00, "due": "2026-10-10", "status": "PAID", "paid_at": datetime.now(timezone.utc)}
            ]

            for bi in bills_data:
                cur.execute("SELECT bill_id FROM bill_payments WHERE bill_id = %s;", (bi["bill_id"],))
                if not cur.fetchone():
                    cur.execute(
                        "INSERT INTO bill_payments (bill_id, user_id, biller_name, amount, due_date, status, paid_at) VALUES (%s, %s, %s, %s, %s, %s, %s);",
                        (bi["bill_id"], bi["user_id"], bi["biller"], bi["amount"], bi["due"], bi["status"], bi["paid_at"])
                    )
                    inserted_counts["bill_payments"] += 1

            # ----------------------------------------------------------------
            # 12. NOTIFICATIONS
            # ----------------------------------------------------------------
            notifications_data = [
                {"user_id": alice_uuid, "msg": "Your monthly SIP of $500.00 is scheduled for Nov 1."},
                {"user_id": bob_uuid, "msg": "Your electricity bill of $145.50 is due on Nov 5."},
                {"user_id": charlie_uuid, "msg": "Welcome to TrustBank! Your KYC application is under review."}
            ]

            for n in notifications_data:
                cur.execute("SELECT notification_id FROM notifications WHERE user_id = %s AND message = %s;", (n["user_id"], n["msg"]))
                if not cur.fetchone():
                    n_id = get_deterministic_uuid(f"notif.{n['user_id']}.{n['msg'][:10]}")
                    cur.execute(
                        "INSERT INTO notifications (notification_id, user_id, message, is_read) VALUES (%s, %s, %s, FALSE);",
                        (n_id, n["user_id"], n["msg"])
                    )
                    inserted_counts["notifications"] += 1

            # ----------------------------------------------------------------
            # 13. BUDGETS
            # ----------------------------------------------------------------
            current_month = datetime.now().strftime("%Y-%m")
            budgets_data = [
                {"user_id": alice_uuid, "cat": "Groceries", "limit": 800.00, "month": current_month},
                {"user_id": alice_uuid, "cat": "Dining & Entertainment", "limit": 400.00, "month": current_month},
                {"user_id": bob_uuid, "cat": "Utilities", "limit": 300.00, "month": current_month}
            ]

            for bg in budgets_data:
                cur.execute("SELECT budget_id FROM budgets WHERE user_id = %s AND category = %s AND month_year = %s;", (bg["user_id"], bg["cat"], bg["month"]))
                if not cur.fetchone():
                    bg_id = get_deterministic_uuid(f"budget.{bg['user_id']}.{bg['cat']}.{bg['month']}")
                    cur.execute(
                        "INSERT INTO budgets (budget_id, user_id, category, monthly_limit, month_year) VALUES (%s, %s, %s, %s, %s);",
                        (bg_id, bg["user_id"], bg["cat"], bg["limit"], bg["month"])
                    )
                    inserted_counts["budgets"] += 1

            # ----------------------------------------------------------------
            # 14. SUPPORT TICKETS
            # ----------------------------------------------------------------
            tickets_data = [
                {"ticket_id": "TICK-ALICE-01", "user_id": alice_uuid, "subject": "International wire inquiry", "cat": "Transfers", "msg": "Requesting confirmation on foreign exchange fees.", "status": "OPEN", "priority": "MEDIUM"},
                {"ticket_id": "TICK-CHARLIE-01", "user_id": charlie_uuid, "subject": "KYC document question", "cat": "Account", "msg": "Submitted driving license, when will it be approved?", "status": "OPEN", "priority": "HIGH"}
            ]

            for t in tickets_data:
                cur.execute("SELECT ticket_id FROM support_tickets WHERE ticket_id = %s;", (t["ticket_id"],))
                if not cur.fetchone():
                    cur.execute(
                        "INSERT INTO support_tickets (ticket_id, user_id, subject, category, message, status, priority) VALUES (%s, %s, %s, %s, %s, %s, %s);",
                        (t["ticket_id"], t["user_id"], t["subject"], t["cat"], t["msg"], t["status"], t["priority"])
                    )
                    inserted_counts["support_tickets"] += 1

            # ----------------------------------------------------------------
            # 15. FRAUD / AML SCENARIO ALERTS (Prototype Testing Only)
            # ----------------------------------------------------------------
            cur.execute("SELECT alert_id FROM fraud_alerts WHERE alert_id = 'ALT-AML-DAVID-01';")
            if not cur.fetchone():
                cur.execute("""
                    INSERT INTO fraud_alerts (
                        alert_id, transaction_id, user_id, rule_name, severity, risk_score, details, status
                    ) VALUES (
                        'ALT-AML-DAVID-01', NULL, %s, 'HIGH_VALUE_THRESHOLD_EXCEEDED', 'CRITICAL', 95,
                        '{"rule_id": "AML_VEL_001", "threshold": 50000.0, "observed_amount": 60000.0, "note": "Academic prototype scenario"}',
                        'NEW'
                    );
                """, (david_uuid,))
                inserted_counts["fraud_alerts"] += 1

        conn.commit()
        logger.info("Database seeding transaction committed successfully.")
    except Exception as e:
        conn.rollback()
        logger.error(f"Seeding transaction failed and was rolled back: {e}")
        raise e
    finally:
        conn.close()

    return inserted_counts

if __name__ == "__main__":
    counts = seed_database()
    print("\n--- Seed Insertion Summary ---")
    for entity, count in counts.items():
        print(f"  {entity}: +{count} records")
    print("------------------------------\n")
