"""
Operations Controller (Phase 15-D: Operations, Compliance & Administration Workflows)
Provides business logic and authorization enforcement for Operations personnel:
- KYC queue inspection, document review, and authorized approve/reject transitions.
- Help desk support ticket queue, status transitions, and resolution recording.
- Customer search and comprehensive read-only customer/account reports.
- Enforces strict role authorization (Operations and Administrator only).
- Read-only data isolation: completely prohibits direct balance manipulation.
"""

from decimal import Decimal, InvalidOperation
from typing import Optional, List, Dict, Any, Tuple
from datetime import datetime, timezone
import uuid
import logging
from psycopg2.extras import RealDictCursor

from app.db.connection import DatabaseAdapter
from app.utils.audit_logger import AuditLogger
from app.controllers.auth_controller import AuthController, SessionData

logger = logging.getLogger(__name__)

# Permitted roles for Operations workflows
AUTHORIZED_OPERATIONS_ROLES = {"Operations", "Administrator"}

class OperationsController:
    """
    Operations & Help Desk Controller.
    Enforces role boundaries (Operations/Administrator), validates legal state transitions,
    records acting staff attribution, and protects sensitive customer data.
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

    def _require_operations_role(self, session: Optional[SessionData]) -> SessionData:
        """
        Enforces default-deny role authorization for Operations functions.
        Only users with 'Operations' or 'Administrator' roles may access.
        """
        if session is None or not hasattr(session, "session_id") or not session.session_id:
            raise PermissionError("Access denied: Unauthenticated request. Operations session required.")

        is_valid, active_session, msg = self.auth.validate_session(session.session_id)
        if not is_valid or active_session is None:
            raise PermissionError(f"Access denied: Session invalid or expired ({msg}).")

        if active_session.role_name not in AUTHORIZED_OPERATIONS_ROLES:
            raise PermissionError(
                f"Access denied: User '{active_session.username}' with role '{active_session.role_name}' "
                "is not authorized for Operations portal workflows."
            )

        return active_session

    # =========================================================================
    # 1. KYC VERIFICATION QUEUE & REVIEW
    # =========================================================================

    def get_kyc_queue(
        self,
        session: Optional[SessionData],
        status_filter: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Retrieves KYC submission records for operational review.
        Includes customer username, full name, document metadata, and status.
        Sensitive document numbers are masked for data privacy.
        """
        self._require_operations_role(session)

        query = """
            SELECT k.kyc_id, k.user_id, u.username, p.full_name, p.email, p.phone_number,
                   k.document_type, k.document_number, k.status, k.verified_at,
                   COALESCE(k.created_at, k.verified_at, u.created_at) AS submitted_at
            FROM kyc_records k
            JOIN users u ON k.user_id = u.user_id
            LEFT JOIN user_profiles p ON u.user_id = p.user_id
        """
        params = []

        if status_filter and status_filter.strip().upper() not in ("ALL", ""):
            query += " WHERE k.status = %s"
            params.append(status_filter.strip().upper())

        query += " ORDER BY COALESCE(k.created_at, k.verified_at, u.created_at) DESC"

        conn = self.db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(query, tuple(params))
                rows = cur.fetchall()
                results = []
                for r in rows:
                    item = dict(r)
                    item["kyc_id"] = str(item["kyc_id"])
                    item["user_id"] = str(item["user_id"])
                    doc_num = item.get("document_number") or ""
                    # Mask document number: show only last 4 chars
                    if len(doc_num) > 4:
                        item["masked_document_number"] = f"••••••••{doc_num[-4:]}"
                    else:
                        item["masked_document_number"] = doc_num
                    results.append(item)
                return results
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def review_kyc(
        self,
        session: Optional[SessionData],
        kyc_id: str,
        action: str,
        notes: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Reviews a pending KYC submission and records the decision.
        - Valid actions: 'APPROVE' (status -> 'VERIFIED') or 'REJECT' (status -> 'REJECTED').
        - Legal state transition: Only records with status='PENDING' may be reviewed.
        - Repeated actions or reviewing already verified/rejected records are safely rejected.
        - Row locking: SELECT ... FOR UPDATE prevents concurrent review races.
        - Attribution: Records staff user ID, username, action, and timestamp.
        """
        active_session = self._require_operations_role(session)
        clean_kid = (kyc_id or "").strip()
        clean_action = (action or "").strip().upper()

        if clean_action not in ("APPROVE", "REJECT"):
            raise ValueError(f"Invalid KYC review action '{action}'. Permitted actions: APPROVE, REJECT.")

        target_status = "VERIFIED" if clean_action == "APPROVE" else "REJECTED"

        conn = self.db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT kyc_id, user_id, document_type, status FROM kyc_records WHERE kyc_id = %s FOR UPDATE", (clean_kid,))
                record = cur.fetchone()
                if not record:
                    raise ValueError(f"KYC record '{clean_kid}' not found.")

                current_status = record["status"] or "PENDING"
                if current_status != "PENDING":
                    raise ValueError(
                        f"Invalid state transition: KYC record '{clean_kid}' has status '{current_status}'. "
                        "Only PENDING submissions may be approved or rejected."
                    )

                cur.execute("""
                    UPDATE kyc_records
                    SET status = %s, verified_at = CURRENT_TIMESTAMP
                    WHERE kyc_id = %s
                    RETURNING kyc_id, user_id, document_type, status, verified_at
                """, (target_status, clean_kid))
                updated = cur.fetchone()

                # Persist required audit records within the same PostgreSQL transaction
                self.audit.log_event(
                    user_id=str(active_session.user_id),
                    session_id=active_session.session_id,
                    operation="UPDATE",
                    target_table="kyc_records",
                    target_record_id=clean_kid,
                    old_value={"status": current_status},
                    new_value={
                        "status": target_status,
                        "action": clean_action,
                        "reviewer": active_session.username,
                        "notes": (notes or "").strip()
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

        res = dict(updated)
        res["kyc_id"] = str(res["kyc_id"])
        res["user_id"] = str(res["user_id"])
        res["action"] = clean_action
        res["reviewed_by"] = active_session.username
        return res

    # =========================================================================
    # 2. SUPPORT TICKET QUEUE & STATUS TRANSITIONS
    # =========================================================================

    def get_support_queue(
        self,
        session: Optional[SessionData],
        status_filter: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Retrieves all customer support inquiries for operational resolution.
        """
        self._require_operations_role(session)

        query = """
            SELECT t.ticket_id, t.user_id, u.username, p.full_name, t.subject, t.category,
                   t.priority, t.status, t.message, t.created_at, t.updated_at
            FROM support_tickets t
            JOIN users u ON t.user_id = u.user_id
            LEFT JOIN user_profiles p ON u.user_id = p.user_id
        """
        params = []

        if status_filter and status_filter.strip().upper() not in ("ALL", ""):
            query += " WHERE t.status = %s"
            params.append(status_filter.strip().upper())

        query += " ORDER BY t.created_at DESC"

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

    def update_ticket_status(
        self,
        session: Optional[SessionData],
        ticket_id: str,
        new_status: str,
        resolution_notes: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Transitions a support ticket status and records staff resolution notes.
        Valid status transitions:
        - OPEN -> IN_PROGRESS, RESOLVED, CLOSED
        - IN_PROGRESS -> RESOLVED, CLOSED
        - RESOLVED -> CLOSED, IN_PROGRESS
        - CLOSED is a terminal state; cannot be transitioned further without re-opening.
        Row locking with FOR UPDATE ensures concurrent safety.
        """
        active_session = self._require_operations_role(session)
        clean_tid = (ticket_id or "").strip()
        clean_status = (new_status or "").strip().upper()

        if clean_status not in ("OPEN", "IN_PROGRESS", "RESOLVED", "CLOSED"):
            raise ValueError(f"Invalid ticket status '{new_status}'. Permitted: OPEN, IN_PROGRESS, RESOLVED, CLOSED.")

        conn = self.db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT ticket_id, user_id, status, message FROM support_tickets WHERE ticket_id = %s FOR UPDATE", (clean_tid,))
                ticket = cur.fetchone()
                if not ticket:
                    raise ValueError(f"Support ticket '{clean_tid}' not found.")

                curr_status = ticket["status"] or "OPEN"
                if curr_status == clean_status:
                    return dict(ticket)

                if curr_status == "CLOSED" and clean_status != "OPEN":
                    raise ValueError(f"Cannot transition ticket '{clean_tid}' from CLOSED status directly to {clean_status}.")

                # Append resolution notes to message trail
                curr_msg = ticket["message"] or ""
                staff_tag = f"\n\n[Staff Note by {active_session.username} @ {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}]:\n{(resolution_notes or 'Status transitioned').strip()}"
                new_msg = curr_msg + staff_tag

                cur.execute("""
                    UPDATE support_tickets
                    SET status = %s, message = %s, updated_at = CURRENT_TIMESTAMP
                    WHERE ticket_id = %s
                    RETURNING ticket_id, user_id, subject, category, priority, status, message, updated_at
                """, (clean_status, new_msg, clean_tid))
                updated = cur.fetchone()

                # Persist required audit records within the same PostgreSQL transaction
                self.audit.log_event(
                    user_id=str(active_session.user_id),
                    session_id=active_session.session_id,
                    operation="UPDATE",
                    target_table="support_tickets",
                    target_record_id=clean_tid,
                    old_value={"status": curr_status},
                    new_value={
                        "status": clean_status,
                        "updated_by": active_session.username,
                        "notes": (resolution_notes or "").strip()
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

        res = dict(updated)
        res["user_id"] = str(res["user_id"])
        return res

    # =========================================================================
    # 3. CUSTOMER SEARCH & ACCOUNT REPORTS
    # =========================================================================

    def search_customers(
        self,
        session: Optional[SessionData],
        query: str
    ) -> List[Dict[str, Any]]:
        """
        Searches customer directory by username, full name, email, or account number.
        Returns customer profile summaries and active account counts.
        Strictly excludes passwords, password hashes, or sensitive keys.
        """
        self._require_operations_role(session)
        clean_q = (query or "").strip()

        if not clean_q:
            return []

        search_pattern = f"%{clean_q}%"

        conn = self.db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("""
                    SELECT u.user_id, u.username, u.status as account_status, u.created_at as registered_at,
                           p.full_name, p.email, p.phone_number, p.address,
                           COALESCE((SELECT status FROM kyc_records WHERE user_id = u.user_id ORDER BY created_at DESC LIMIT 1), 'UNVERIFIED') as kyc_status,
                           COUNT(DISTINCT b.account_id) as total_bank_accounts,
                           COALESCE(SUM(b.balance), 0.0000) as aggregate_balance
                    FROM users u
                    LEFT JOIN user_profiles p ON u.user_id = p.user_id
                    LEFT JOIN bank_accounts b ON u.user_id = b.user_id
                    WHERE u.role_id = 'R1'
                      AND (u.username ILIKE %s OR p.full_name ILIKE %s OR p.email ILIKE %s OR b.account_id ILIKE %s)
                    GROUP BY u.user_id, u.username, u.status, u.created_at, p.full_name, p.email, p.phone_number, p.address
                    ORDER BY u.username ASC
                    LIMIT 25;
                """, (search_pattern, search_pattern, search_pattern, search_pattern))
                rows = cur.fetchall()
                results = []
                for r in rows:
                    item = dict(r)
                    item["user_id"] = str(item["user_id"])
                    item["aggregate_balance"] = Decimal(str(item["aggregate_balance"]))
                    results.append(item)
                return results
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def get_customer_account_report(
        self,
        session: Optional[SessionData],
        user_id: str
    ) -> Dict[str, Any]:
        """
        Generates a comprehensive read-only operational dossier for a target customer.
        Includes accounts, masked cards, loans, recent transactions, and KYC status.
        Does NOT permit direct balance manipulation or modification.
        """
        self._require_operations_role(session)
        clean_uid = (user_id or "").strip()

        conn = self.db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                # 1. Customer User & Profile
                cur.execute("""
                    SELECT u.user_id, u.username, u.status, u.created_at,
                           p.full_name, p.email, p.phone_number, p.address
                    FROM users u
                    LEFT JOIN user_profiles p ON u.user_id = p.user_id
                    WHERE u.user_id = %s
                """, (clean_uid,))
                user_info = cur.fetchone()
                if not user_info:
                    raise ValueError(f"Customer with user_id '{clean_uid}' not found.")

                user_dossier = dict(user_info)
                user_dossier["user_id"] = str(user_dossier["user_id"])

                # 2. Bank Accounts
                cur.execute("""
                    SELECT account_id, account_type, bank_name, ifsc_code, balance, status, created_at
                    FROM bank_accounts
                    WHERE user_id = %s
                    ORDER BY account_id ASC
                """, (clean_uid,))
                accounts = []
                for a in cur.fetchall():
                    ad = dict(a)
                    ad["balance"] = Decimal(str(ad["balance"]))
                    accounts.append(ad)

                # 3. Cards (PCI-DSS masked)
                cur.execute("""
                    SELECT card_id, card_type, card_last4, card_network, expiry_date, status, issued_at
                    FROM cards
                    WHERE user_id = %s
                    ORDER BY issued_at DESC
                """, (clean_uid,))
                cards = []
                for c in cur.fetchall():
                    cd = dict(c)
                    cd["masked_pan"] = f"•••• •••• •••• {cd.get('card_last4', '0000')}"
                    cards.append(cd)

                # 4. KYC Submissions
                cur.execute("""
                    SELECT kyc_id, document_type, document_number, status, verified_at, created_at
                    FROM kyc_records
                    WHERE user_id = %s
                    ORDER BY created_at DESC
                """, (clean_uid,))
                kyc_list = []
                for k in cur.fetchall():
                    kd = dict(k)
                    kd["kyc_id"] = str(kd["kyc_id"])
                    doc_n = kd.get("document_number") or ""
                    kd["masked_document_number"] = f"••••••••{doc_n[-4:]}" if len(doc_n) > 4 else doc_n
                    kyc_list.append(kd)

                # 5. Active Loans
                cur.execute("""
                    SELECT loan_id, loan_amount, outstanding_balance, interest_rate, status, created_at
                    FROM loans
                    WHERE user_id = %s
                    ORDER BY created_at DESC
                """, (clean_uid,))
                loans = []
                for l in cur.fetchall():
                    ld = dict(l)
                    ld["loan_amount"] = Decimal(str(ld["loan_amount"]))
                    ld["outstanding_balance"] = Decimal(str(ld["outstanding_balance"]))
                    loans.append(ld)

                # 6. Recent Transactions
                acc_ids = [a["account_id"] for a in accounts]
                transactions = []
                if acc_ids:
                    cur.execute("""
                        SELECT transaction_id, sender_account_id, receiver_account_id, amount,
                               transaction_type, status, timestamp
                        FROM transactions
                        WHERE sender_account_id = ANY(%s) OR receiver_account_id = ANY(%s)
                        ORDER BY timestamp DESC
                        LIMIT 15
                    """, (acc_ids, acc_ids))
                    for t in cur.fetchall():
                        td = dict(t)
                        td["amount"] = Decimal(str(td["amount"]))
                        transactions.append(td)

                return {
                    "customer": user_dossier,
                    "accounts": accounts,
                    "cards": cards,
                    "kyc_records": kyc_list,
                    "loans": loans,
                    "recent_transactions": transactions,
                    "report_generated_at": datetime.now(timezone.utc).isoformat(),
                    "report_generated_by": session.username
                }
        finally:
            try:
                conn.close()
            except Exception:
                pass
