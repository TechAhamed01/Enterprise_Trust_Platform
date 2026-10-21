from decimal import Decimal, InvalidOperation
from typing import Optional
import uuid
import logging
from app.db.connection import DatabaseAdapter
from app.utils.audit_logger import AuditLogger
from app.controllers.auth_controller import AuthController, SessionData

logger = logging.getLogger(__name__)

MAX_NUMERIC_15_4 = Decimal('99999999999.9999')

def _validate_numeric_15_4(val: Decimal, field_name: str = "Amount", allow_zero: bool = False):
    """
    Validates that a Decimal value strictly conforms to PostgreSQL NUMERIC(15,4):
    - Must be a finite number (rejects NaN, Infinity, -Infinity).
    - Must be positive, or non-negative if allow_zero=True.
    - Precision: Maximum 11 integer digits (value <= 99,999,999,999.9999).
    - Scale: Must be exactly representable with at most 4 fractional decimal places.
      Insignificant trailing zeros (e.g. Decimal('1.23000')) are accepted.
      Values requiring mathematical rounding (e.g. Decimal('1.23001')) are rejected.
    """
    if not val.is_finite():
        raise ValueError(f"{field_name} must be a finite number.")
    if allow_zero:
        if val < Decimal('0'):
            raise ValueError(f"{field_name} cannot be negative.")
    else:
        if val <= Decimal('0'):
            raise ValueError(f"{field_name} must be positive.")

    # Precision check: NUMERIC(15,4) allows at most 11 digits before decimal point
    if val > MAX_NUMERIC_15_4:
        raise ValueError(f"{field_name} exceeds maximum supported NUMERIC(15,4) precision ({MAX_NUMERIC_15_4}).")

    # Mathematical scale check: verify exact representability in 4 decimal places without loss
    if val != val.quantize(Decimal('0.0001')):
        raise ValueError(f"{field_name} exceeds maximum supported scale of 4 decimal places (NUMERIC(15,4)).")

class AccountController:
    def __init__(self, db_adapter=None, audit_logger=None, auth_controller=None):
        self.db = db_adapter or DatabaseAdapter()
        self.audit = audit_logger or AuditLogger()
        self.auth = auth_controller or AuthController(db_adapter=self.db, audit_logger=self.audit)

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

    def transfer_funds(self, from_account: str, to_account: str, amount, session: Optional[SessionData] = None) -> str:
        # 1. Session Validation Guard (Fail-Fast before opening DB connection)
        if session is None or not hasattr(session, "session_id") or not session.session_id:
            raise PermissionError("Access denied: Unauthenticated transfer attempt. An active SessionData context is required.")

        is_valid, active_session, msg = self.auth.validate_session(session.session_id)
        if not is_valid or active_session is None:
            raise PermissionError(f"Access denied: Session invalid or expired ({msg}).")

        # 2. Input & Monetary Amount Validation using Decimal
        if from_account == to_account:
            raise ValueError("Source and destination accounts must be distinct.")

        try:
            if isinstance(amount, Decimal):
                amount_dec = amount
            elif isinstance(amount, (int, str)):
                amount_dec = Decimal(str(amount).strip())
            elif isinstance(amount, float):
                amount_dec = Decimal(str(amount))
            else:
                raise ValueError("Invalid amount type.")
        except (InvalidOperation, TypeError):
            raise ValueError("Invalid transfer amount.")

        _validate_numeric_15_4(amount_dec, "Transfer amount", allow_zero=False)

        # 3. Transaction Scope with Guaranteed Rollback and Cleanup
        conn = self.db.get_connection()
        try:
            with conn.cursor() as cur:
                # Row-level locking to prevent race conditions
                accs = sorted([from_account, to_account])
                cur.execute("SELECT account_id, balance, user_id FROM bank_accounts WHERE account_id IN %s FOR UPDATE", (tuple(accs),))
                rows = cur.fetchall()
                if len(rows) != 2:
                    raise ValueError("One or both accounts do not exist.")

                balances = {row[0]: Decimal(str(row[1])) for row in rows}
                user_ids = {row[0]: str(row[2]) for row in rows}

                # Validate existing balances before arithmetic and authorization/business checks
                for acc_id in (from_account, to_account):
                    _validate_numeric_15_4(balances[acc_id], f"Existing balance for account '{acc_id}'", allow_zero=True)

                # Strict default-deny source-account ownership enforcement (Zero Admin Bypass)
                source_owner_id = user_ids[from_account]
                if str(active_session.user_id) != str(source_owner_id):
                    raise PermissionError(
                        f"Access denied: Caller '{active_session.username}' does not own source account '{from_account}'. "
                        "Cross-account transfers are strictly prohibited."
                    )

                if balances[from_account] < amount_dec:
                    raise ValueError("Insufficient funds.")

                new_bal_from = balances[from_account] - amount_dec
                new_bal_to = balances[to_account] + amount_dec

                _validate_numeric_15_4(new_bal_from, "Resulting source balance", allow_zero=True)
                _validate_numeric_15_4(new_bal_to, "Resulting destination balance", allow_zero=True)

                # Perform balance updates with Decimal precision
                cur.execute("UPDATE bank_accounts SET balance = %s WHERE account_id = %s", (new_bal_from, from_account))
                cur.execute("UPDATE bank_accounts SET balance = %s WHERE account_id = %s", (new_bal_to, to_account))

                # Record transaction with collision-resistant 128-bit UUID identifier (prefixed with 'TX-')
                tx_id = f"TX-{uuid.uuid4().hex.upper()}"
                cur.execute(
                    "INSERT INTO transactions (transaction_id, sender_account_id, receiver_account_id, amount, transaction_type, status) VALUES (%s, %s, %s, %s, 'TRANSFER', 'COMPLETED')",
                    (tx_id, from_account, to_account, amount_dec)
                )
                conn.commit()
        except Exception:
            try:
                conn.rollback()
            except Exception:
                pass
            raise
        finally:
            try:
                conn.close()
            except Exception:
                pass

        # 4. Post-Commit Audit Logging with Real Authenticated Session ID
        # Architectural Note on Audit Persistence:
        # AuditLogger.log_event executes asynchronously on a separate background daemon thread.
        # Its invocation confirms successful enqueueing/dispatch attempt only; it does not and cannot
        # report asynchronous background persistence failures to the caller (such exceptions are caught
        # and logged internally within the background worker).
        # Therefore, durable audit persistence in PostgreSQL or System A is not confirmed at this point.
        # The financial transaction has already committed atomically in PostgreSQL.
        real_session_id = active_session.session_id

        try:
            self.audit.log_event(
                user_id=user_ids[from_account],
                session_id=real_session_id,
                operation="UPDATE",
                target_table="bank_accounts",
                target_record_id=from_account,
                old_value={"balance": str(balances[from_account])},
                new_value={"balance": str(new_bal_from)}
            )
            self.audit.log_event(
                user_id=user_ids[to_account],
                session_id=real_session_id,
                operation="UPDATE",
                target_table="bank_accounts",
                target_record_id=to_account,
                old_value={"balance": str(balances[to_account])},
                new_value={"balance": str(new_bal_to)}
            )
            self.audit.log_event(
                user_id=user_ids[from_account],
                session_id=real_session_id,
                operation="INSERT",
                target_table="transactions",
                target_record_id=tx_id,
                old_value=None,
                new_value={"amount": str(amount_dec), "type": "TRANSFER", "status": "COMPLETED"}
            )
        except Exception as e:
            # Catches synchronous invocation/enqueueing failures only (e.g. payload serialization or thread dispatch).
            # The financial transfer has already committed atomically in PostgreSQL and is never rolled back.
            logger.warning(
                f"Financial transfer {tx_id} committed atomically, but audit log synchronous dispatch/enqueueing "
                f"encountered an error: {e}"
            )

        return tx_id
