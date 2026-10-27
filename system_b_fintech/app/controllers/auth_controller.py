from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from typing import Optional, List, Dict, Any, Tuple
import secrets
import logging
import json
import os
from psycopg2.extras import RealDictCursor

from app.db.connection import DatabaseAdapter
from app.utils.password_security import PasswordSecurity
from app.utils.audit_logger import AuditLogger

logger = logging.getLogger(__name__)

@dataclass
class SessionData:
    session_id: str
    user_id: str
    username: str
    role_id: str
    role_name: str
    permissions: List[str]
    ip_address: str
    login_time: datetime

class AuthController:
    """
    Manages user authentication, session lifecycle, credential verification,
    and role-based authorization checks.
    """
    def __init__(self, db_adapter: Optional[DatabaseAdapter] = None, audit_logger: Optional[AuditLogger] = None, session_timeout_seconds: Optional[int] = None):
        self.db = db_adapter or DatabaseAdapter()
        self.audit = audit_logger or AuditLogger()
        if session_timeout_seconds is not None:
            self.session_timeout_seconds = int(session_timeout_seconds)
        else:
            env_timeout = os.getenv("ETP_SESSION_TIMEOUT_SECONDS")
            self.session_timeout_seconds = int(env_timeout) if env_timeout and env_timeout.isdigit() else 43200  # Default 12 hours

    def authenticate(self, username: str, plain_password: str, client_ip: str = "127.0.0.1") -> Tuple[bool, Optional[SessionData], str]:
        """
        Validates user credentials against stored PBKDF2 hash, issues an active session token,
        and logs the authentication event.
        Never logs plaintext passwords.
        """
        if not username or not plain_password:
            return False, None, "Username and password are required."

        clean_username = username.strip().lower()

        with self.db.get_connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("""
                    SELECT u.user_id, u.username, u.password_hash, u.status, u.role_id,
                           r.role_name, r.permissions
                    FROM users u
                    LEFT JOIN roles r ON u.role_id = r.role_id
                    WHERE LOWER(u.username) = %s;
                """, (clean_username,))
                user = cur.fetchone()

        if not user:
            logger.warning(f"Authentication failed: username '{clean_username}' not found.")
            return False, None, "Invalid username or password."

        # Check account status
        if user['status'] != 'ACTIVE':
            logger.warning(f"Authentication rejected: user '{clean_username}' has status '{user['status']}'.")
            return False, None, f"User account is {user['status'].lower()}."

        # Verify password using PBKDF2-HMAC-SHA256
        is_valid = PasswordSecurity.verify_password(plain_password, user['password_hash'])
        if not is_valid:
            logger.warning(f"Authentication failed: invalid password for user '{clean_username}'.")
            return False, None, "Invalid username or password."

        # Generate 64-character cryptographically secure session token
        session_id = "SESS-" + secrets.token_hex(28).upper()

        # Parse permissions list from JSONB
        raw_perms = user.get('permissions')
        if isinstance(raw_perms, list):
            permissions = raw_perms
        elif isinstance(raw_perms, str):
            try:
                permissions = json.loads(raw_perms)
            except Exception:
                permissions = []
        else:
            permissions = []

        # Opportunistically sweep stale sessions without blocking authentication
        try:
            self.sweep_expired_sessions()
        except Exception as e:
            logger.debug(f"Opportunistic session sweep during auth encountered error: {e}")

        # Issue session in PostgreSQL sessions table
        with self.db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    INSERT INTO sessions (session_id, user_id, ip_address, login_time, status)
                    VALUES (%s, %s, %s, CURRENT_TIMESTAMP, 'ACTIVE');
                """, (session_id, user['user_id'], client_ip))
                conn.commit()

        session_data = SessionData(
            session_id=session_id,
            user_id=str(user['user_id']),
            username=user['username'],
            role_id=user['role_id'] or "",
            role_name=user['role_name'] or "Customer",
            permissions=permissions,
            ip_address=client_ip,
            login_time=datetime.now(timezone.utc)
        )

        # Record audit log event for successful login
        self.audit.log_event(
            user_id=str(user['user_id']),
            session_id=session_id,
            operation="LOGIN",
            target_table="sessions",
            target_record_id=session_id,
            old_value=None,
            new_value={"username": clean_username, "role": user.get('role_name'), "ip": client_ip}
        )

        return True, session_data, "Authentication successful."

    def validate_session(self, session_id: str) -> Tuple[bool, Optional[SessionData], str]:
        """
        Validates an existing session ID, checks expiry timeout, verifies user account status,
        and returns the active SessionData context.
        """
        if not session_id or not session_id.strip():
            return False, None, "Invalid session token."

        with self.db.get_connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("""
                    SELECT s.session_id, s.user_id, s.ip_address, s.login_time, s.logout_time, s.status,
                           u.username, u.status AS user_status, u.role_id,
                           r.role_name, r.permissions
                    FROM sessions s
                    JOIN users u ON s.user_id = u.user_id
                    LEFT JOIN roles r ON u.role_id = r.role_id
                    WHERE s.session_id = %s;
                """, (session_id.strip(),))
                row = cur.fetchone()

        if not row:
            return False, None, "Session not found."

        if row['status'] != 'ACTIVE':
            return False, None, f"Session has been {row['status'].lower()}."

        if row['user_status'] != 'ACTIVE':
            return False, None, f"User account is {row['user_status'].lower()}."

        # Calculate session age against configured timeout
        login_time = row['login_time']
        if login_time.tzinfo is None:
            login_time = login_time.replace(tzinfo=timezone.utc)

        now = datetime.now(timezone.utc)
        elapsed_seconds = (now - login_time).total_seconds()

        if elapsed_seconds > self.session_timeout_seconds:
            # Mark session as expired
            with self.db.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        UPDATE sessions
                        SET status = 'EXPIRED', logout_time = CURRENT_TIMESTAMP
                        WHERE session_id = %s;
                    """, (session_id,))
                    conn.commit()
            return False, None, "Session has expired. Please log in again."

        # Parse permissions
        raw_perms = row.get('permissions')
        if isinstance(raw_perms, list):
            permissions = raw_perms
        elif isinstance(raw_perms, str):
            try:
                permissions = json.loads(raw_perms)
            except Exception:
                permissions = []
        else:
            permissions = []

        session_data = SessionData(
            session_id=row['session_id'],
            user_id=str(row['user_id']),
            username=row['username'],
            role_id=row['role_id'] or "",
            role_name=row['role_name'] or "Customer",
            permissions=permissions,
            ip_address=row['ip_address'] or "127.0.0.1",
            login_time=login_time
        )

        return True, session_data, "Session active."

    def logout(self, session_id: str) -> bool:
        """
        Closes an active session, setting status to 'LOGGED_OUT' and recording logout_time.
        """
        if not session_id:
            return False

        with self.db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    UPDATE sessions
                    SET status = 'LOGGED_OUT', logout_time = CURRENT_TIMESTAMP
                    WHERE session_id = %s AND status = 'ACTIVE';
                """, (session_id,))
                affected = cur.rowcount
                conn.commit()

        return affected > 0

    def revoke_session(self, session_id: str) -> bool:
        """
        Revokes a session immediately (administrative action or security alert).
        """
        if not session_id:
            return False

        with self.db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    UPDATE sessions
                    SET status = 'REVOKED', logout_time = CURRENT_TIMESTAMP
                    WHERE session_id = %s;
                """, (session_id,))
                affected = cur.rowcount
                conn.commit()

        return affected > 0

    def revoke_all_user_sessions(self, user_id: str) -> int:
        """
        Revokes all active sessions for a given user (e.g., on password change or security suspension).
        """
        with self.db.get_connection() as conn:
            with conn.cursor() as cur:
                cur.execute("""
                    UPDATE sessions
                    SET status = 'REVOKED', logout_time = CURRENT_TIMESTAMP
                    WHERE user_id = %s AND status = 'ACTIVE';
                """, (user_id,))
                affected = cur.rowcount
                conn.commit()

        return affected

    def sweep_expired_sessions(self, timeout_seconds: Optional[int] = None) -> int:
        """
        Database session-expiration sweep.
        Transitions all 'ACTIVE' database sessions exceeding the timeout threshold
        to 'EXPIRED' with logout_time set to CURRENT_TIMESTAMP.
        Returns the number of sessions transitioned.
        """
        effective_timeout = timeout_seconds if timeout_seconds is not None else self.session_timeout_seconds
        cutoff = datetime.now(timezone.utc) - timedelta(seconds=effective_timeout)

        try:
            with self.db.get_connection() as conn:
                with conn.cursor() as cur:
                    cur.execute("""
                        UPDATE sessions
                        SET status = 'EXPIRED', logout_time = CURRENT_TIMESTAMP
                        WHERE status = 'ACTIVE' AND login_time < %s;
                    """, (cutoff,))
                    affected = cur.rowcount
                    conn.commit()
            if affected > 0:
                logger.info(f"Database session sweep completed: transitioned {affected} stale sessions to 'EXPIRED'.")
            return affected
        except Exception as e:
            logger.error(f"Failed to execute database session expiration sweep: {e}")
            raise

    # ------------------------------------------------------------------------
    # Authorization & Ownership Enforcement
    # ------------------------------------------------------------------------
    def has_permission(self, session: SessionData, required_permission: str) -> bool:
        """Checks if the session role has the required permission."""
        if not session:
            return False
        # Administrator role has wildcard access
        if session.role_id in ("ROLE_ADMIN", "R_ADMIN") or session.role_name.lower() in ("admin", "administrator"):
            return True
        return required_permission in session.permissions

    def require_permission(self, session: SessionData, required_permission: str) -> None:
        """Enforces permission check, raising PermissionError if unauthorized."""
        if not self.has_permission(session, required_permission):
            raise PermissionError(f"Access denied: Missing required permission '{required_permission}'.")

    def has_role(self, session: SessionData, allowed_roles: List[str]) -> bool:
        """Checks if the session belongs to one of the allowed role names or IDs."""
        if not session:
            return False
        allowed_normalized = [r.lower() for r in allowed_roles]
        return (
            session.role_id.lower() in allowed_normalized or
            session.role_name.lower() in allowed_normalized
        )

    def require_role(self, session: SessionData, allowed_roles: List[str]) -> None:
        """Enforces role check, raising PermissionError if unauthorized."""
        if not self.has_role(session, allowed_roles):
            raise PermissionError(f"Access denied: Role '{session.role_name}' is not authorized for this operation.")

    def enforce_ownership(self, session: SessionData, resource_owner_id: str, allow_admin_override: bool = True) -> None:
        """
        Enforces customer record ownership.
        Customers can only view and mutate records where resource_owner_id matches session.user_id.
        Administrators and Operations personnel can access if allow_admin_override is enabled.
        """
        if not session:
            raise PermissionError("Access denied: Unauthenticated session.")

        is_owner = (str(session.user_id) == str(resource_owner_id))
        if is_owner:
            return

        # Check for administrative or operations override
        if allow_admin_override:
            if self.has_role(session, ["ROLE_ADMIN", "admin", "administrator", "ROLE_OPERATIONS", "operations"]):
                return

        raise PermissionError("Access denied: You do not have permission to access or modify records belonging to another customer.")
