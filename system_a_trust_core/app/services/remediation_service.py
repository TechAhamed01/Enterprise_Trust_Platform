"""
Remediation Service (Phase 17 & 18 - Multi-Table Surveillance & One-Click State Rollback)
Restores corrupted/tampered database records across multiple tables (bank_accounts, wallets, users, transactions)
to their authoritative, cryptographically verified snapshots and logs an immutable remediation event
within a single atomic database transaction.
Handles UPDATE_TAMPER, DELETE_TAMPER, and UNAUTHORIZED_INSERT incidents.
"""

import os
import uuid
import logging
from decimal import Decimal, InvalidOperation
from datetime import datetime, timezone
from typing import Dict, Any, Optional
import psycopg2
import psycopg2.extras
from fastapi import HTTPException, status

try:
    from system_a_trust_core.app.services.alert_engine import alert_engine, AlertEngine
except ImportError:
    from app.services.alert_engine import alert_engine, AlertEngine

logger = logging.getLogger(__name__)

DEFAULT_ADMIN_DB_URL = os.getenv(
    "ADMIN_DB_URL",
    f"dbname={os.getenv('DB_NAME', 'etp_db')} user={os.getenv('ADMIN_DB_USER', 'etp_admin')} "
    f"password={os.getenv('ADMIN_DB_PASS', 'etp_admin_password')} host={os.getenv('DB_HOST', 'localhost')} "
    f"port={os.getenv('DB_PORT', '5433')}"
)

TABLE_PKS = {
    "bank_accounts": "account_id",
    "wallets": "wallet_id",
    "users": "user_id",
    "transactions": "transaction_id"
}


class RemediationService:
    """
    Handles atomic rollback, row recovery, and ghost removal of security incident targets
    using privileged administrative credentials.
    """

    def __init__(self, admin_db_url: Optional[str] = None, engine: Optional[AlertEngine] = None):
        self.admin_db_url = admin_db_url or DEFAULT_ADMIN_DB_URL
        self.alert_engine = engine or alert_engine

    def get_admin_connection(self):
        """Creates a dedicated administrative database connection."""
        return psycopg2.connect(self.admin_db_url)

    def revert_incident(self, incident_id: str) -> Dict[str, Any]:
        """
        Executes atomic rollback for the specified incident:
        1. Validates incident existence, snapshot integrity, and idempotent state.
        2. Dispatches remediation based on incident_type:
           - UPDATE_TAMPER: Restores corrupted columns back to trusted snapshot.
           - DELETE_TAMPER: Re-inserts deleted entity using authoritative audit snapshot.
           - UNAUTHORIZED_INSERT: Quarantines/deletes the ghost record from raw database.
        3. Appends an immutable audit log entry (operation: SYSTEM_ROLLBACK_REMEDIATION).
        4. Transitions incident state in AlertEngine to RESOLVED.
        """
        # 1. Existence Check
        incident = self.alert_engine.get_incident(incident_id)
        if not incident:
            logger.warning(f"[RemediationService] Incident {incident_id} not found.")
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Incident '{incident_id}' not found."
            )

        # 2. Idempotency Guard
        current_status = incident.get("status", "OPEN").upper()
        if current_status in ("RESOLVED", "REVERTED"):
            logger.info(f"[RemediationService] Incident {incident_id} already remediated (status: {current_status}).")
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Incident '{incident_id}' has already been remediated/resolved."
            )

        incident_type = incident.get("incident_type", "UPDATE_TAMPER").upper()
        target_table = incident.get("table")
        target_record_id = incident.get("record_id")
        current_state = incident.get("current_state") or {}
        trusted_state = incident.get("expected_state") or incident.get("trusted_state")

        if not target_table or not target_record_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Incident missing mandatory target table or record ID."
            )

        # 3. Trusted State / Authoritative Snapshot Validation
        if incident_type != "UNAUTHORIZED_INSERT":
            if not trusted_state or not isinstance(trusted_state, dict):
                logger.error(f"[RemediationService] Incident {incident_id} missing valid trusted state.")
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Incident '{incident_id}' does not contain a valid trusted state snapshot."
                )

        now_dt = datetime.now(timezone.utc)
        now_iso = now_dt.isoformat()
        conn = None
        pk_col = TABLE_PKS.get(target_table, f"{target_table[:-1]}_id" if target_table.endswith("s") else "id")
        audit_old_value = current_state
        audit_new_value = trusted_state
        restored_state = trusted_state

        # 4. Atomic Database Restoration & Audit Log
        try:
            conn = self.get_admin_connection()
            with conn.cursor() as cur:

                # --- CASE A: UNAUTHORIZED_INSERT -> Remove / Quarantine Ghost Record ---
                if incident_type == "UNAUTHORIZED_INSERT":
                    logger.warning(f"[RemediationService] Quarantining ghost row from {target_table} (PK: {target_record_id})...")
                    cur.execute(f"DELETE FROM {target_table} WHERE {pk_col} = %s;", (str(target_record_id),))
                    audit_old_value = current_state
                    audit_new_value = {"status": "REMOVED_UNAUTHORIZED_ROW", "record_id": str(target_record_id)}
                    restored_state = audit_new_value

                # --- CASE B: DELETE_TAMPER -> Re-insert Deleted Entity from Snapshot ---
                elif incident_type == "DELETE_TAMPER":
                    logger.warning(f"[RemediationService] Recovering deleted row in {target_table} (PK: {target_record_id})...")
                    # Fetch auxiliary creation metadata from historical audit logs if necessary
                    cur.execute(
                        """
                        SELECT user_id, new_value FROM audit_logs
                        WHERE target_table = %s AND target_record_id = %s
                        ORDER BY timestamp DESC LIMIT 1;
                        """,
                        (target_table, str(target_record_id))
                    )
                    hist = cur.fetchone()
                    hist_user_id = hist[0] if hist else None
                    hist_new_val = hist[1] if (hist and hist[1]) else {}

                    merged_state = {**hist_new_val, **trusted_state}

                    if target_table == "wallets":
                        u_id = merged_state.get("user_id") or hist_user_id
                        bal = Decimal(str(merged_state.get("balance", "0.0000")))
                        st = merged_state.get("status", "ACTIVE")
                        cur.execute(
                            """
                            INSERT INTO wallets (wallet_id, user_id, balance, status)
                            VALUES (%s, %s, %s, %s)
                            ON CONFLICT (wallet_id) DO UPDATE SET balance = EXCLUDED.balance, status = EXCLUDED.status;
                            """,
                            (str(target_record_id), u_id, bal, st)
                        )
                    elif target_table == "bank_accounts":
                        u_id = merged_state.get("user_id") or hist_user_id
                        acc_type = merged_state.get("account_type", "SAVINGS")
                        b_name = merged_state.get("bank_name", "TrustBank Core")
                        ifsc = merged_state.get("ifsc_code", "TB001")
                        bal = Decimal(str(merged_state.get("balance", "0.0000")))
                        st = merged_state.get("status", "ACTIVE")
                        cur.execute(
                            """
                            INSERT INTO bank_accounts (account_id, user_id, account_type, bank_name, ifsc_code, balance, status)
                            VALUES (%s, %s, %s, %s, %s, %s, %s)
                            ON CONFLICT (account_id) DO UPDATE SET balance = EXCLUDED.balance, status = EXCLUDED.status;
                            """,
                            (str(target_record_id), u_id, acc_type, b_name, ifsc, bal, st)
                        )
                    elif target_table == "users":
                        uname = merged_state.get("username", f"restored_{str(target_record_id)[:8]}")
                        pwd_hash = merged_state.get("password_hash", "restored_hash")
                        r_id = merged_state.get("role_id", "R1")
                        st = merged_state.get("status", "ACTIVE")
                        cur.execute(
                            """
                            INSERT INTO users (user_id, username, password_hash, role_id, status)
                            VALUES (%s, %s, %s, %s, %s)
                            ON CONFLICT (user_id) DO UPDATE SET username = EXCLUDED.username, status = EXCLUDED.status;
                            """,
                            (str(target_record_id), uname, pwd_hash, r_id, st)
                        )
                    elif target_table == "transactions":
                        s_id = merged_state.get("sender_account_id")
                        r_id = merged_state.get("receiver_account_id")
                        amt = Decimal(str(merged_state.get("amount", "1.0000")))
                        ttype = merged_state.get("transaction_type") or merged_state.get("type", "TRANSFER")
                        st = merged_state.get("status", "COMPLETED")
                        cur.execute(
                            """
                            INSERT INTO transactions (transaction_id, sender_account_id, receiver_account_id, amount, transaction_type, status)
                            VALUES (%s, %s, %s, %s, %s, %s)
                            ON CONFLICT (transaction_id) DO NOTHING;
                            """,
                            (str(target_record_id), s_id, r_id, amt, ttype, st)
                        )
                    else:
                        raise ValueError(f"Unsupported table for DELETE_TAMPER recovery: {target_table}")

                    audit_old_value = {"status": "DELETED"}
                    audit_new_value = trusted_state
                    restored_state = trusted_state

                # --- CASE C: UPDATE_TAMPER -> Restore Corrupted Columns to Trusted State ---
                else:
                    logger.info(f"[RemediationService] Restoring corrupted row in {target_table} (PK: {target_record_id})...")
                    if target_table in ("bank_accounts", "wallets"):
                        set_clauses = []
                        params = []
                        if "balance" in trusted_state:
                            try:
                                set_clauses.append("balance = %s")
                                params.append(Decimal(str(trusted_state["balance"])))
                            except (InvalidOperation, TypeError) as conv_err:
                                raise ValueError(f"Invalid balance format: {conv_err}")
                        if "status" in trusted_state:
                            set_clauses.append("status = %s")
                            params.append(str(trusted_state["status"]))

                        if not set_clauses:
                            raise ValueError(f"No valid update columns in trusted state for {target_table}: {trusted_state}")

                        params.append(str(target_record_id))
                        cur.execute(f"UPDATE {target_table} SET {', '.join(set_clauses)} WHERE {pk_col} = %s;", tuple(params))
                        if cur.rowcount == 0:
                            raise RuntimeError(f"Target record '{target_record_id}' not found in table '{target_table}'.")

                    elif target_table == "users":
                        set_clauses = []
                        params = []
                        for col in ("status", "username", "role_id"):
                            if col in trusted_state:
                                set_clauses.append(f"{col} = %s")
                                params.append(str(trusted_state[col]))
                        if not set_clauses:
                            raise ValueError(f"No valid update columns for users: {trusted_state}")
                        params.append(str(target_record_id))
                        cur.execute(f"UPDATE users SET {', '.join(set_clauses)} WHERE user_id = %s;", tuple(params))
                        if cur.rowcount == 0:
                            raise RuntimeError(f"Target user '{target_record_id}' not found.")

                    elif target_table == "transactions":
                        set_clauses = []
                        params = []
                        for col in ("sender_account_id", "receiver_account_id", "status"):
                            if col in trusted_state:
                                set_clauses.append(f"{col} = %s")
                                params.append(str(trusted_state[col]))
                        if "amount" in trusted_state:
                            set_clauses.append("amount = %s")
                            params.append(Decimal(str(trusted_state["amount"])))
                        ttype = trusted_state.get("transaction_type") or trusted_state.get("type")
                        if ttype:
                            set_clauses.append("transaction_type = %s")
                            params.append(str(ttype))

                        if set_clauses:
                            params.append(str(target_record_id))
                            cur.execute(f"UPDATE transactions SET {', '.join(set_clauses)} WHERE transaction_id = %s;", tuple(params))
                        if cur.rowcount == 0:
                            raise RuntimeError(f"Target transaction '{target_record_id}' not found.")

                    else:
                        # Generic single-record table update
                        set_clauses = []
                        params = []
                        for k, v in trusted_state.items():
                            if k != pk_col:
                                set_clauses.append(f"{k} = %s")
                                params.append(v)
                        if set_clauses:
                            params.append(str(target_record_id))
                            cur.execute(f"UPDATE {target_table} SET {', '.join(set_clauses)} WHERE {pk_col} = %s;", tuple(params))
                        if cur.rowcount == 0:
                            raise RuntimeError(f"Target record '{target_record_id}' not found in table '{target_table}'.")

                    audit_old_value = current_state
                    audit_new_value = trusted_state
                    restored_state = trusted_state

                # Insert immutable audit record within the same transaction
                audit_log_id = str(uuid.uuid4())
                cur.execute(
                    """
                    INSERT INTO audit_logs (
                        log_id, session_id, user_id, operation, target_table, target_record_id,
                        old_value, new_value, ip_address, timestamp
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s);
                    """,
                    (
                        audit_log_id,
                        "SYSTEM_SOC_REMEDIATION",
                        None,
                        "SYSTEM_ROLLBACK_REMEDIATION",
                        target_table,
                        str(target_record_id),
                        psycopg2.extras.Json(audit_old_value),
                        psycopg2.extras.Json(audit_new_value),
                        "127.0.0.1",
                        now_dt
                    )
                )

            # Atomic commit
            conn.commit()
            logger.info(
                f"[RemediationService] Successfully remediated {target_table}:{target_record_id} "
                f"({incident_type}). Audit log: {audit_log_id}"
            )

        except HTTPException:
            if conn:
                conn.rollback()
            raise
        except Exception as db_err:
            if conn:
                try:
                    conn.rollback()
                except Exception:
                    pass
            logger.error(f"[RemediationService] Database remediation transaction failed: {db_err}")
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail=f"Database remediation transaction failed: {str(db_err)}"
            )
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

        # 5. Incident Status Update in AlertEngine
        remediation_meta = {
            "reverted_at": now_iso,
            "reverted_by": "SYSTEM_SOC_REMEDIATION",
            "target_table": target_table,
            "target_record_id": str(target_record_id),
            "incident_type": incident_type,
            "restored_state": restored_state,
            "audit_operation": "SYSTEM_ROLLBACK_REMEDIATION",
            "audit_log_id": audit_log_id
        }
        self.alert_engine.update_incident_status(
            incident_id=incident_id,
            status="RESOLVED",
            remediation_metadata=remediation_meta
        )

        return {
            "status": "success",
            "incident_id": incident_id,
            "reverted_record": str(target_record_id),
            "incident_type": incident_type,
            "restored_state": restored_state,
            "remediation_metadata": remediation_meta
        }


remediation_service = RemediationService()
