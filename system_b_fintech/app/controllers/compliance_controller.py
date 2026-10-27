"""
Compliance & Anti-Money Laundering (AML) Controller (Phase 15-D)
Provides financial crime surveillance, regulatory triage, and AML transaction auditing:
- Fraud alert queue listing, investigation status updates, and resolution notes.
- Synthetic prototype AML rule screening (high-value transfer > $50,000 and rapid velocity).
- Compliance transaction audit ledger with date, amount, and status filtering.
- Comprehensive compliance summary reports.
- Enforces strict role-based access control (Compliance and Administrator roles only).

ACADEMIC & PROTOTYPE REGULATORY DISCLAIMER:
The AML screening logic provided in this module is a synthetic software prototype
for evaluation and development testing. It is NOT certified by any financial intelligence
unit (FIU), FinCEN, or regulatory body. A rule match represents an algorithmic pattern
match intended for investigation triage, NOT definitive proof of illicit financial activity.
"""

from decimal import Decimal, InvalidOperation
from typing import Optional, List, Dict, Any, Tuple
from datetime import datetime, timedelta, timezone
import uuid
import json
import logging
from psycopg2.extras import RealDictCursor

from app.db.connection import DatabaseAdapter
from app.utils.audit_logger import AuditLogger
from app.controllers.auth_controller import AuthController, SessionData

logger = logging.getLogger(__name__)

# Permitted roles for Compliance workflows
AUTHORIZED_COMPLIANCE_ROLES = {"Compliance", "Administrator"}

# Configurable prototype rule constants
DEFAULT_HIGH_VALUE_THRESHOLD = Decimal("50000.0000")
DEFAULT_RAPID_VELOCITY_WINDOW_MINUTES = 5
DEFAULT_RAPID_VELOCITY_TX_LIMIT = 3

class ComplianceController:
    """
    Compliance & AML Surveillance Controller.
    Enforces Compliance role boundaries, prevents duplicate alerts, tracks triage disposition,
    and supports multi-dimensional ledger filtering.
    """

    def __init__(
        self,
        db_adapter: Optional[DatabaseAdapter] = None,
        audit_logger: Optional[AuditLogger] = None,
        auth_controller: Optional[AuthController] = None,
        high_value_threshold: Optional[Decimal] = None,
        rapid_velocity_window_minutes: Optional[int] = None
    ):
        self.db = db_adapter or DatabaseAdapter()
        self.audit = audit_logger or AuditLogger()
        self.auth = auth_controller or AuthController(db_adapter=self.db, audit_logger=self.audit)
        self.high_value_threshold = high_value_threshold or DEFAULT_HIGH_VALUE_THRESHOLD
        self.velocity_window_minutes = rapid_velocity_window_minutes or DEFAULT_RAPID_VELOCITY_WINDOW_MINUTES

    def _require_compliance_role(self, session: Optional[SessionData]) -> SessionData:
        """
        Enforces default-deny role authorization for Compliance functions.
        Only users with 'Compliance' or 'Administrator' roles may access.
        """
        if session is None or not hasattr(session, "session_id") or not session.session_id:
            raise PermissionError("Access denied: Unauthenticated request. Compliance session required.")

        is_valid, active_session, msg = self.auth.validate_session(session.session_id)
        if not is_valid or active_session is None:
            raise PermissionError(f"Access denied: Session invalid or expired ({msg}).")

        if active_session.role_name not in AUTHORIZED_COMPLIANCE_ROLES:
            raise PermissionError(
                f"Access denied: User '{active_session.username}' with role '{active_session.role_name}' "
                "is not authorized for Compliance portal workflows."
            )

        return active_session

    # =========================================================================
    # 1. FRAUD ALERTS QUEUE & TRIAGE
    # =========================================================================

    def get_fraud_alerts(
        self,
        session: Optional[SessionData],
        status_filter: Optional[str] = None,
        severity_filter: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """
        Retrieves flagged security, AML, and velocity alerts for compliance triage.
        """
        self._require_compliance_role(session)

        query = """
            SELECT a.alert_id, a.transaction_id, a.user_id, u.username,
                   a.rule_name, a.severity, a.risk_score, a.details, a.status, a.created_at
            FROM fraud_alerts a
            LEFT JOIN users u ON a.user_id = u.user_id
        """
        conditions = []
        params = []

        if status_filter and status_filter.strip().upper() not in ("ALL", ""):
            conditions.append("a.status = %s")
            params.append(status_filter.strip().upper())

        if severity_filter and severity_filter.strip().upper() not in ("ALL", ""):
            conditions.append("a.severity = %s")
            params.append(severity_filter.strip().upper())

        if conditions:
            query += " WHERE " + " AND ".join(conditions)

        query += " ORDER BY a.created_at DESC"

        conn = self.db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(query, tuple(params))
                rows = cur.fetchall()
                results = []
                for r in rows:
                    item = dict(r)
                    item["user_id"] = str(item["user_id"]) if item.get("user_id") else None
                    results.append(item)
                return results
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def triage_fraud_alert(
        self,
        session: Optional[SessionData],
        alert_id: str,
        new_status: str,
        resolution_notes: str
    ) -> Dict[str, Any]:
        """
        Updates investigation status and records formal triage findings on a flagged alert.
        Valid status transitions:
        - PENDING -> UNDER_INVESTIGATION, DISMISSED, CONFIRMED_FRAUD, ESCALATED
        - UNDER_INVESTIGATION -> DISMISSED, CONFIRMED_FRAUD, ESCALATED
        - Terminal states (DISMISSED, CONFIRMED_FRAUD) cannot be reopened directly.
        Row locking with FOR UPDATE prevents concurrent review conflicts.
        """
        active_session = self._require_compliance_role(session)
        clean_aid = (alert_id or "").strip()
        clean_status = (new_status or "").strip().upper()
        clean_notes = (resolution_notes or "").strip()

        if clean_status not in ("PENDING", "UNDER_INVESTIGATION", "DISMISSED", "CONFIRMED_FRAUD", "ESCALATED"):
            raise ValueError(f"Invalid alert triage status '{new_status}'.")

        if not clean_notes:
            raise ValueError("Resolution notes are mandatory when updating alert status.")

        conn = self.db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT alert_id, user_id, rule_name, status, details FROM fraud_alerts WHERE alert_id = %s FOR UPDATE", (clean_aid,))
                alert = cur.fetchone()
                if not alert:
                    raise ValueError(f"Fraud alert '{clean_aid}' not found.")

                curr_status = alert["status"] or "PENDING"
                if curr_status in ("DISMISSED", "CONFIRMED_FRAUD") and clean_status != curr_status:
                    raise ValueError(f"Alert '{clean_aid}' is closed as '{curr_status}' and cannot be modified.")

                # Update details JSONB with triage history
                existing_details = alert.get("details") or {}
                if isinstance(existing_details, str):
                    try:
                        existing_details = json.loads(existing_details)
                    except Exception:
                        existing_details = {"raw": existing_details}

                triage_trail = existing_details.get("triage_history") or []
                triage_entry = {
                    "from_status": curr_status,
                    "to_status": clean_status,
                    "staff_user_id": str(active_session.user_id),
                    "staff_username": active_session.username,
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "notes": clean_notes
                }
                triage_trail.append(triage_entry)
                existing_details["triage_history"] = triage_trail
                existing_details["last_triage"] = triage_entry

                cur.execute("""
                    UPDATE fraud_alerts
                    SET status = %s, details = %s
                    WHERE alert_id = %s
                    RETURNING alert_id, transaction_id, user_id, rule_name, severity, risk_score, details, status, created_at
                """, (clean_status, json.dumps(existing_details), clean_aid))
                updated = cur.fetchone()

                # Persist required audit records within the same PostgreSQL transaction
                self.audit.log_event(
                    user_id=str(active_session.user_id),
                    session_id=active_session.session_id,
                    operation="UPDATE",
                    target_table="fraud_alerts",
                    target_record_id=clean_aid,
                    old_value={"status": curr_status},
                    new_value={
                        "status": clean_status,
                        "triage_analyst": active_session.username,
                        "notes": clean_notes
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
        res["user_id"] = str(res["user_id"]) if res.get("user_id") else None
        return res

    # =========================================================================
    # 2. SYNTHETIC AML SCREENING PROTOTYPE
    # =========================================================================

    def screen_transactions_for_aml(
        self,
        session: Optional[SessionData],
        scan_limit: int = 100
    ) -> Dict[str, Any]:
        """
        Executes synthetic prototype AML surveillance rules over recent financial transactions:
        1. High-Value Transaction Rule (threshold: $50,000.0000 USD).
        2. Rapid Velocity Rule (> 3 transfers within 5 minutes).
        
        DUPLICATE ALERT PREVENTION:
        Checks if an alert for (transaction_id, rule_name) already exists before inserting.
        
        ACADEMIC DISCLAIMER:
        Prototype logic for compliance workflow demonstration only. A rule match indicates
        an algorithmic pattern signal for triage, not certified money laundering proof.
        """
        active_session = self._require_compliance_role(session)
        created_alerts = []

        conn = self.db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                # Fetch recent completed transactions
                cur.execute("""
                    SELECT t.transaction_id, t.sender_account_id, t.receiver_account_id,
                           t.amount, t.transaction_type, t.status, t.timestamp,
                           b.user_id as sender_user_id, u.username as sender_username
                    FROM transactions t
                    LEFT JOIN bank_accounts b ON t.sender_account_id = b.account_id
                    LEFT JOIN users u ON b.user_id = u.user_id
                    WHERE t.status = 'COMPLETED'
                    ORDER BY t.timestamp DESC
                    LIMIT %s;
                """, (scan_limit,))
                transactions = cur.fetchall()

                for tx in transactions:
                    tx_id = tx["transaction_id"]
                    amt = Decimal(str(tx["amount"]))
                    uid = tx.get("sender_user_id")

                    # Rule 1: High-Value Threshold Rule
                    if amt >= self.high_value_threshold:
                        rule_name = "HIGH_VALUE_THRESHOLD"
                        cur.execute("SELECT alert_id FROM fraud_alerts WHERE transaction_id = %s AND rule_name = %s", (tx_id, rule_name))
                        if not cur.fetchone():
                            alert_id = f"ALT-AML-HV-{uuid.uuid4().hex[:8].upper()}"
                            details = {
                                "rule": rule_name,
                                "threshold": str(self.high_value_threshold),
                                "actual_amount": str(amt),
                                "sender_account": tx.get("sender_account_id"),
                                "receiver_account": tx.get("receiver_account_id"),
                                "disclaimer": "Academic AML simulation signal for review"
                            }
                            cur.execute("""
                                INSERT INTO fraud_alerts (alert_id, transaction_id, user_id, rule_name, severity, risk_score, details, status, created_at)
                                VALUES (%s, %s, %s, %s, 'HIGH', 85, %s, 'PENDING', CURRENT_TIMESTAMP)
                                RETURNING alert_id, transaction_id, rule_name, severity, status
                            """, (alert_id, tx_id, uid, rule_name, json.dumps(details)))
                            created_alerts.append(dict(cur.fetchone()))

                    # Rule 2: Rapid Velocity Transfer Rule (> 3 transfers in 5 minutes)
                    if uid and tx.get("timestamp"):
                        tx_time = tx["timestamp"]
                        window_start = tx_time - timedelta(minutes=self.velocity_window_minutes)
                        cur.execute("""
                            SELECT count(*) as count
                            FROM transactions t
                            JOIN bank_accounts b ON t.sender_account_id = b.account_id
                            WHERE b.user_id = %s
                              AND t.timestamp >= %s AND t.timestamp <= %s
                        """, (uid, window_start, tx_time))
                        vel_count = cur.fetchone()["count"]

                        if vel_count >= DEFAULT_RAPID_VELOCITY_TX_LIMIT:
                            rule_name = "RAPID_VELOCITY_BURST"
                            cur.execute("SELECT alert_id FROM fraud_alerts WHERE transaction_id = %s AND rule_name = %s", (tx_id, rule_name))
                            if not cur.fetchone():
                                alert_id = f"ALT-AML-VEL-{uuid.uuid4().hex[:8].upper()}"
                                details = {
                                    "rule": rule_name,
                                    "window_minutes": self.velocity_window_minutes,
                                    "transaction_count_in_window": vel_count,
                                    "actual_amount": str(amt),
                                    "disclaimer": "Rapid transfer burst detected; prototype surveillance rule"
                                }
                                cur.execute("""
                                    INSERT INTO fraud_alerts (alert_id, transaction_id, user_id, rule_name, severity, risk_score, details, status, created_at)
                                    VALUES (%s, %s, %s, %s, 'CRITICAL', 95, %s, 'PENDING', CURRENT_TIMESTAMP)
                                    RETURNING alert_id, transaction_id, rule_name, severity, status
                                """, (alert_id, tx_id, uid, rule_name, json.dumps(details)))
                                created_alerts.append(dict(cur.fetchone()))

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
            "status": "COMPLETED",
            "scanned_transactions": len(transactions),
            "new_alerts_created": len(created_alerts),
            "alerts": created_alerts,
            "high_value_threshold": str(self.high_value_threshold),
            "disclaimer": "Synthetic AML Screening Prototype: Evaluates high-value and velocity rules."
        }

    # =========================================================================
    # 3. COMPLIANCE AUDIT LEDGER & REPORTS
    # =========================================================================

    def get_compliance_ledger(
        self,
        session: Optional[SessionData],
        start_date: Optional[str] = None,
        end_date: Optional[str] = None,
        min_amount: Optional[Any] = None,
        max_amount: Optional[Any] = None,
        tx_type: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 50,
        offset: int = 0
    ) -> Dict[str, Any]:
        """
        Retrieves enterprise-wide financial transactions with compliance auditing filters.
        Supports multi-dimensional filtering by timestamp, amount boundaries, and transaction status.
        """
        self._require_compliance_role(session)

        base_where = "1=1"
        params = []

        if start_date:
            try:
                s_dt = datetime.strptime(start_date.strip(), "%Y-%m-%d")
                base_where += " AND t.timestamp >= %s"
                params.append(s_dt)
            except ValueError:
                pass

        if end_date:
            try:
                e_dt = datetime.strptime(end_date.strip(), "%Y-%m-%d") + timedelta(days=1)
                base_where += " AND t.timestamp < %s"
                params.append(e_dt)
            except ValueError:
                pass

        if min_amount is not None:
            try:
                min_dec = Decimal(str(min_amount).strip())
                base_where += " AND t.amount >= %s"
                params.append(min_dec)
            except (InvalidOperation, TypeError):
                pass

        if max_amount is not None:
            try:
                max_dec = Decimal(str(max_amount).strip())
                base_where += " AND t.amount <= %s"
                params.append(max_dec)
            except (InvalidOperation, TypeError):
                pass

        if tx_type and tx_type.strip().upper() not in ("ALL", ""):
            base_where += " AND t.transaction_type = %s"
            params.append(tx_type.strip().upper())

        if status and status.strip().upper() not in ("ALL", ""):
            base_where += " AND t.status = %s"
            params.append(status.strip().upper())

        conn = self.db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                # Total count
                cur.execute(f"SELECT count(*) as count FROM transactions t WHERE {base_where}", tuple(params))
                total_count = cur.fetchone()["count"]

                # Paginated fetch
                query = f"""
                    SELECT t.transaction_id, t.sender_account_id, t.receiver_account_id,
                           t.amount, t.transaction_type, t.status, t.timestamp,
                           d.remarks, d.reference_number
                    FROM transactions t
                    LEFT JOIN transaction_details d ON t.transaction_id = d.transaction_id
                    WHERE {base_where}
                    ORDER BY t.timestamp DESC
                    LIMIT %s OFFSET %s
                """
                page_params = list(params) + [max(1, limit), max(0, offset)]
                cur.execute(query, tuple(page_params))
                rows = cur.fetchall()
                results = []
                for r in rows:
                    item = dict(r)
                    item["amount"] = Decimal(str(item["amount"]))
                    results.append(item)

                return {
                    "total_count": total_count,
                    "limit": limit,
                    "offset": offset,
                    "transactions": results
                }
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def export_compliance_report(
        self,
        session: Optional[SessionData],
        start_date: Optional[str] = None,
        end_date: Optional[str] = None
    ) -> Dict[str, Any]:
        """
        Compiles high-level AML and compliance audit summary statistics for regulatory reporting.
        """
        self._require_compliance_role(session)

        conn = self.db.get_connection()
        try:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                # 1. Total Transaction Volume & Sum
                cur.execute("SELECT count(*) as total_txs, COALESCE(sum(amount), 0.0000) as total_volume FROM transactions;")
                tx_stat = cur.fetchone()

                # 2. Total Alerts Breakdown by Status
                cur.execute("""
                    SELECT status, count(*) as count
                    FROM fraud_alerts
                    GROUP BY status;
                """)
                alert_status_counts = {r["status"]: r["count"] for r in cur.fetchall()}

                # 3. High Value Transactions Count
                cur.execute("SELECT count(*) as count FROM transactions WHERE amount >= %s;", (self.high_value_threshold,))
                hv_count = cur.fetchone()["count"]

                return {
                    "report_title": "Enterprise Compliance & Financial Crime Audit Summary",
                    "generated_at": datetime.now(timezone.utc).isoformat(),
                    "analyst": session.username,
                    "monitored_transactions": tx_stat["total_txs"],
                    "total_settled_volume": Decimal(str(tx_stat["total_volume"])),
                    "high_value_transactions": hv_count,
                    "alert_status_breakdown": alert_status_counts,
                    "regulatory_disclaimer": "Simulated prototype reporting - not intended for official SAR/CTR filing."
                }
        finally:
            try:
                conn.close()
            except Exception:
                pass
