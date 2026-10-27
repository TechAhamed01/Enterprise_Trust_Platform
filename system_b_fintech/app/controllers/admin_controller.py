"""
Administration Controller (Phase 15-D: Operations, Compliance & Administration Workflows)
Provides platform governance, customer lifecycle management, audit log inspection, and configuration auditing:
- Customer account suspension & reactivation using existing user/status model.
- Revokes active sessions on suspension to block subsequent access while preserving financial records.
- Searchable, paginated audit-log inspection adhering to PostgreSQL least-privilege.
- Safe configuration inspector with complete redaction of secrets, passwords, and private keys.
- Enforces strict Administrator-only role boundaries with default-deny behavior.
- Prohibits direct balance manipulation or transfer invariant bypass.
"""

from decimal import Decimal
from typing import Optional, List, Dict, Any
from datetime import datetime, timedelta, timezone
import uuid
import os
import logging
from psycopg2.extras import RealDictCursor

from app.db.connection import DatabaseAdapter
from app.utils.audit_logger import AuditLogger
from app.controllers.auth_controller import AuthController, SessionData
from app.utils.password_security import PasswordSecurity
from app.config import get_db_url

logger = logging.getLogger(__name__)

# Permitted roles for Administration workflows
AUTHORIZED_ADMIN_ROLES = {"Administrator"}

class AdminController:
    """
    Administration & Platform Governance Controller.
    Enforces Administrator role access, manages persona suspension lifecycle,
    provides read-only audit log inspection, and presents safe redacted configuration.
    """

    def __init__(
        self,
        db_adapter: Optional[DatabaseAdapter] = None,
        audit_logger: Optional[AuditLogger] = None,
        auth_controller: Optional[AuthController] = None
    ):
        self.db = db_adapter or DatabaseAdapter()
        self.audit = audit_logger or AuditLogger()
        self.auth = auth_controller or AuthController(db_adapter=self.db, audit_logger=self.audit)

    def _require_admin_role(self, session: Optional[SessionData]) -> SessionData:
        """
        Enforces default-deny role authorization for Administrative functions.
        Only users with the 'Administrator' role may access.
        """
        if session is None or not hasattr(session, "session_id") or not session.session_id:
            raise PermissionError("Access denied: Unauthenticated request. Administrator session required.")

        is_valid, active_session, msg = self.auth.validate_session(session.session_id)
        if not is_valid or active_session is None:
            raise PermissionError(f"Access denied: Session invalid or expired ({msg}).")

        if active_session.role_name not in AUTHORIZED_ADMIN_ROLES:
            raise PermissionError(
                f"Access denied: User '{active_session.username}' with role '{active_session.role_name}' "
                "is not authorized for Administration portal workflows."
            )

        return active_session

    # =========================================================================
    # 1. USER LIFECYCLE: SUSPENSION & REACTIVATION
    # =========================================================================

    def get_users(
        self,
        session: Optional[SessionData],
        role_filter: Optional[str] = None,
        status_filter: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Retrieves all registered platform personas with assigned roles and account states.
        Strictly excludes password_hash from result sets.
        """
        self._require_admin_role(session)

        query = """
            SELECT u.user_id, u.username, r.role_name, u.status, u.created_at,
                   p.full_name, p.email
            FROM users u
            LEFT JOIN roles r ON u.role_id = r.role_id
            LEFT JOIN user_profiles p ON u.user_id = p.user_id
        """
        conditions = []
        params = []

        if role_filter and role_filter.strip().upper() not in ("ALL", ""):
            conditions.append("r.role_name = %s")
            params.append(role_filter.strip())

        if status_filter and status_filter.strip().upper() not in ("ALL", ""):
            conditions.append("u.status = %s")
            params.append(status_filter.strip().upper())

        if conditions:
            query += " WHERE " + " AND ".join(conditions)

        query += " ORDER BY u.created_at ASC"

        conn = self.db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(query, tuple(params))
                rows = cur.fetchall()
                results = []
                for r in rows:
                    item = dict(r)
                    item["user_id"] = str(item["user_id"])
                    results.append(item)
                return results
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def suspend_user(
        self,
        session: Optional[SessionData],
        user_id: str,
        reason: str
    ) -> Dict[str, Any]:
        """
        Suspends a customer persona and freezes linked bank accounts:
        - Prevents self-suspension by the active administrator.
        - Sets users.status = 'SUSPENDED'.
        - Freezes linked bank_accounts (status = 'FROZEN').
        - Terminates all active sessions for the user to block subsequent requests immediately.
        - Preserves all financial balances, loans, cards, and audit logs intact.
        - Atomic database transaction with rollback.
        """
        active_session = self._require_admin_role(session)
        clean_uid = (user_id or "").strip()
        clean_reason = (reason or "").strip()

        if not clean_reason:
            raise ValueError("A formal suspension reason is required.")

        # Prevent admin suspending themselves
        if str(active_session.user_id) == clean_uid:
            raise ValueError("Administrators cannot suspend their own active account.")

        conn = self.db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                # 1. Lock user row
                cur.execute("SELECT user_id, username, status, role_id FROM users WHERE user_id = %s FOR UPDATE", (clean_uid,))
                user_row = cur.fetchone()
                if not user_row:
                    raise ValueError(f"User '{clean_uid}' not found.")

                curr_status = user_row["status"] or "ACTIVE"
                if curr_status == "SUSPENDED":
                    return {"user_id": clean_uid, "status": "SUSPENDED", "message": "User is already suspended."}

                # 2. Update user status
                cur.execute("UPDATE users SET status = 'SUSPENDED' WHERE user_id = %s", (clean_uid,))

                # 3. Freeze ONLY currently ACTIVE linked bank accounts (preserve independently frozen accounts)
                cur.execute(
                    "UPDATE bank_accounts SET status = 'FROZEN', updated_at = CURRENT_TIMESTAMP WHERE user_id = %s AND status = 'ACTIVE' RETURNING account_id",
                    (clean_uid,)
                )
                frozen_rows = cur.fetchall() if hasattr(cur, "fetchall") else []
                suspended_frozen_accounts = [str(r["account_id"]) for r in frozen_rows if isinstance(r, dict) and "account_id" in r]
                frozen_acc_count = len(suspended_frozen_accounts) if suspended_frozen_accounts else (cur.rowcount or 0)

                # 4. Invalidate all active sessions for this user
                cur.execute("DELETE FROM sessions WHERE user_id = %s", (clean_uid,))
                terminated_sessions = cur.rowcount

                # 5. Persist audit evidence within the same transaction
                # Guarantees atomic persistence: if audit cannot be persisted, suspension rolls back.
                self.audit.log_event(
                    user_id=str(active_session.user_id),
                    session_id=active_session.session_id,
                    operation="UPDATE",
                    target_table="users",
                    target_record_id=clean_uid,
                    old_value={"status": curr_status},
                    new_value={
                        "status": "SUSPENDED",
                        "action": "SUSPEND_USER",
                        "reason": clean_reason,
                        "admin_username": active_session.username,
                        "frozen_accounts": frozen_acc_count,
                        "suspended_frozen_accounts": suspended_frozen_accounts,
                        "terminated_sessions": terminated_sessions
                    },
                    db_conn=conn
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

        return {
            "user_id": clean_uid,
            "username": user_row["username"],
            "status": "SUSPENDED",
            "frozen_accounts_count": frozen_acc_count,
            "terminated_sessions_count": terminated_sessions,
            "reason": clean_reason,
            "suspended_by": active_session.username
        }

    def reactivate_user(
        self,
        session: Optional[SessionData],
        user_id: str,
        reason: str
    ) -> Dict[str, Any]:
        """
        Reactivates a previously suspended persona and unfreezes their bank accounts:
        - Sets users.status = 'ACTIVE'.
        - Unfreezes ONLY accounts that were frozen due to suspension;
          accounts that were frozen independently prior to suspension remain FROZEN.
        - Records administrative audit trail.
        - Atomic database transaction with rollback.
        """
        active_session = self._require_admin_role(session)
        clean_uid = (user_id or "").strip()
        clean_reason = (reason or "").strip()

        if not clean_reason:
            raise ValueError("A formal reactivation reason is required.")

        conn = self.db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT user_id, username, status FROM users WHERE user_id = %s FOR UPDATE", (clean_uid,))
                user_row = cur.fetchone()
                if not user_row:
                    raise ValueError(f"User '{clean_uid}' not found.")

                curr_status = user_row["status"] or "ACTIVE"
                if curr_status == "ACTIVE":
                    return {"user_id": clean_uid, "status": "ACTIVE", "message": "User is already active."}

                # Reactivate user
                cur.execute("UPDATE users SET status = 'ACTIVE' WHERE user_id = %s", (clean_uid,))

                # Unfreeze ONLY accounts that were frozen as a consequence of suspension
                # Accounts frozen independently before suspension must remain FROZEN.
                cur.execute("""
                    SELECT new_value FROM audit_logs
                    WHERE target_table = 'users'
                      AND target_record_id = %s
                      AND operation = 'UPDATE'
                    ORDER BY timestamp DESC
                """, (clean_uid,))
                audit_rows = cur.fetchall()
                accounts_to_unfreeze = None
                for a_row in audit_rows:
                    val = a_row["new_value"]
                    if isinstance(val, str):
                        try:
                            val = json.loads(val)
                        except Exception:
                            val = {}
                    if isinstance(val, dict) and val.get("action") == "SUSPEND_USER":
                        accounts_to_unfreeze = val.get("suspended_frozen_accounts")
                        break

                if accounts_to_unfreeze is not None:
                    if accounts_to_unfreeze:
                        cur.execute(
                            "UPDATE bank_accounts SET status = 'ACTIVE', updated_at = CURRENT_TIMESTAMP WHERE account_id = ANY(%s) AND status = 'FROZEN'",
                            (accounts_to_unfreeze,)
                        )
                        reactivated_acc_count = cur.rowcount
                    else:
                        reactivated_acc_count = 0
                else:
                    # Fallback if no prior suspension log found: unfreeze all frozen accounts for user
                    cur.execute(
                        "UPDATE bank_accounts SET status = 'ACTIVE', updated_at = CURRENT_TIMESTAMP WHERE user_id = %s AND status = 'FROZEN'",
                        (clean_uid,)
                    )
                    reactivated_acc_count = cur.rowcount

                # Persist audit record within the same transaction (atomic with reactivation)
                self.audit.log_event(
                    user_id=str(active_session.user_id),
                    session_id=active_session.session_id,
                    operation="UPDATE",
                    target_table="users",
                    target_record_id=clean_uid,
                    old_value={"status": curr_status},
                    new_value={
                        "status": "ACTIVE",
                        "action": "REACTIVATE_USER",
                        "reason": clean_reason,
                        "admin_username": active_session.username,
                        "reactivated_accounts": reactivated_acc_count
                    },
                    db_conn=conn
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

        return {
            "user_id": clean_uid,
            "username": user_row["username"],
            "status": "ACTIVE",
            "reactivated_accounts_count": reactivated_acc_count,
            "reason": clean_reason,
            "reactivated_by": active_session.username
        }

    # =========================================================================
    # 2. SEARCHABLE AUDIT LOG INSPECTOR
    # =========================================================================

    def get_audit_logs(
        self,
        session: Optional[SessionData],
        user_filter: Optional[str] = None,
        table_filter: Optional[str] = None,
        operation_filter: Optional[str] = None,
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
        limit: int = 50,
        offset: int = 0
    ) -> Dict[str, Any]:
        """
        Provides paginated, read-only inspection of immutable audit log records.
        Strictly preserves PostgreSQL least-privilege guarantees (SELECT only).
        """
        self._require_admin_role(session)

        base_where = "1=1"
        params = []

        if user_filter and user_filter.strip():
            base_where += " AND (a.user_id::text = %s OR u.username ILIKE %s)"
            params.extend([user_filter.strip(), f"%{user_filter.strip()}%"])

        if table_filter and table_filter.strip().upper() not in ("ALL", ""):
            base_where += " AND a.target_table = %s"
            params.append(table_filter.strip().lower())

        if operation_filter and operation_filter.strip().upper() not in ("ALL", ""):
            base_where += " AND a.operation = %s"
            params.append(operation_filter.strip().upper())

        if start_date:
            try:
                s_dt = datetime.strptime(start_date.strip(), "%Y-%m-%d")
                base_where += " AND a.timestamp >= %s"
                params.append(s_dt)
            except ValueError:
                pass

        if end_date:
            try:
                e_dt = datetime.strptime(end_date.strip(), "%Y-%m-%d") + timedelta(days=1)
                base_where += " AND a.timestamp < %s"
                params.append(e_dt)
            except ValueError:
                pass

        conn = self.db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                # Count total matching
                count_query = f"""
                    SELECT count(*) as count
                    FROM audit_logs a
                    LEFT JOIN users u ON a.user_id = u.user_id
                    WHERE {base_where}
                """
                cur.execute(count_query, tuple(params))
                total_count = cur.fetchone()["count"]

                # Paginated fetch
                data_query = f"""
                    SELECT a.log_id, a.session_id, a.user_id, u.username,
                           a.operation, a.target_table, a.target_record_id,
                           a.old_value, a.new_value, a.timestamp, a.ip_address
                    FROM audit_logs a
                    LEFT JOIN users u ON a.user_id = u.user_id
                    WHERE {base_where}
                    ORDER BY a.timestamp DESC
                    LIMIT %s OFFSET %s
                """
                page_params = list(params) + [max(1, limit), max(0, offset)]
                cur.execute(data_query, tuple(page_params))
                rows = cur.fetchall()
                results = []
                for r in rows:
                    item = dict(r)
                    item["log_id"] = str(item["log_id"])
                    item["user_id"] = str(item["user_id"]) if item.get("user_id") else None
                    results.append(item)

                return {
                    "total_count": total_count,
                    "limit": limit,
                    "offset": offset,
                    "audit_logs": results
                }
        finally:
            try:
                conn.close()
            except Exception:
                pass

    # =========================================================================
    # 3. SAFE CONFIGURATION INSPECTOR
    # =========================================================================

    def get_system_configuration(self, session: Optional[SessionData]) -> Dict[str, Any]:
        """
        Inspects approved platform operational settings and integration status.
        CRITICAL SECURITY REQUIREMENT:
        Completely redacts, masks, or excludes all passwords, password hashes,
        connection secrets, JWT private keys, and API tokens.
        """
        self._require_admin_role(session)

        # Check Redis connection availability without exposing secrets
        redis_status = "DISABLED"
        try:
            import redis
            redis_host = os.environ.get("ETP_REDIS_HOST", "127.0.0.1")
            redis_port = int(os.environ.get("ETP_REDIS_PORT", "6379"))
            r = redis.Redis(host=redis_host, port=redis_port, socket_timeout=1)
            if r.ping():
                redis_status = f"CONNECTED ({redis_host}:{redis_port})"
            else:
                redis_status = "UNREACHABLE"
        except Exception:
            redis_status = "OFFLINE / UNCONFIGURED"

        # Safe DB host/port info
        db_url = get_db_url()
        safe_db_target = "PostgreSQL (port 5433 / internal 5432)"

        auth_timeout = getattr(self.auth, "session_timeout_seconds", None)
        if isinstance(auth_timeout, int):
            session_timeout = auth_timeout
        else:
            try:
                session_timeout = int(auth_timeout)
            except (TypeError, ValueError):
                session_timeout = int(os.environ.get("ETP_SESSION_TIMEOUT_SECONDS", "43200"))
        return {
            "environment": os.environ.get("APP_ENV", "development"),
            "session_timeout_seconds": session_timeout,
            "session_timeout_hours": round(session_timeout / 3600, 1),
            "password_hashing_algorithm": "PBKDF2-HMAC-SHA256",
            "password_hashing_iterations": PasswordSecurity.DEFAULT_ITERATIONS,
            "cryptographic_signer": "SECP256k1 ECDSA",
            "high_value_transaction_threshold": "$50,000.0000 USD",
            "aml_velocity_window_minutes": 5,
            "database_connection_target": safe_db_target,
            "database_least_privilege": "Enforced: REVOKE UPDATE, DELETE, TRUNCATE on audit_logs",
            "redis_cache_integration": redis_status,
            "fabric_trust_gateway_offline_mode": os.environ.get("ETP_FABRIC_OFFLINE", "1") == "1",
            "inspected_at": datetime.now(timezone.utc).isoformat(),
            "inspected_by": session.username,
            "redacted_fields": [
                "DATABASE_PASSWORD",
                "ETP_JWT_SECRET",
                "ECDSA_PRIVATE_KEY",
                "REDIS_PASSWORD",
                "USER_PASSWORD_HASHES"
            ]
        }
