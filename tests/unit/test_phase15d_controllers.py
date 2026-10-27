"""
Unit Tests for Phase 15-D: Operations, Compliance & Administration Controllers
Verifies:
- Default-deny role authorization: Non-operations, non-compliance, non-admin sessions rejected.
- Operations: KYC review legal approve/reject state transitions, rejection of illegal/repeated reviews,
  support ticket transitions with staff notes, customer search data isolation, zero balance manipulation.
- Compliance: Alert triage legal transitions, mandatory resolution notes, triage history in JSONB,
  synthetic AML screening (>$50,000 threshold, rapid velocity bursts, duplicate alert suppression, disclaimer).
- Administration: Customer account suspension & reactivation lifecycle, session termination,
  admin self-suspension rejection, searchable audit-log pagination, safe configuration secret redaction.
All tests use isolated mock adapters (mocked DatabaseAdapter, AuthController, AuditLogger).
"""

import sys
import os
import pytest
from decimal import Decimal
from datetime import datetime, timezone, timedelta
from unittest.mock import MagicMock, call
import json

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../system_b_fintech")))

from app.controllers.operations_controller import OperationsController, AUTHORIZED_OPERATIONS_ROLES
from app.controllers.compliance_controller import ComplianceController, AUTHORIZED_COMPLIANCE_ROLES
from app.controllers.admin_controller import AdminController, AUTHORIZED_ADMIN_ROLES
from app.controllers.auth_controller import SessionData

# =============================================================================
# FIXTURES
# =============================================================================

@pytest.fixture
def mock_env():
    """Provides isolated mock adapters for controller unit testing."""
    mock_db = MagicMock()
    mock_conn = MagicMock()
    mock_cur = MagicMock()

    mock_db.get_connection.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

    mock_audit = MagicMock()
    mock_auth = MagicMock()

    # Pre-built test sessions
    customer_session = SessionData(
        session_id="SESS-CUST-ALICE-01",
        user_id="user-alice-uuid-001",
        username="alice",
        role_id="ROLE_CUSTOMER",
        role_name="Customer",
        permissions=["account:read", "account:write"],
        ip_address="192.168.1.10",
        login_time=datetime.now(timezone.utc)
    )

    ops_session = SessionData(
        session_id="SESS-OPS-SARAH-01",
        user_id="user-ops-uuid-002",
        username="ops_sarah",
        role_id="ROLE_OPERATIONS",
        role_name="Operations",
        permissions=["kyc:review", "support:manage"],
        ip_address="192.168.1.20",
        login_time=datetime.now(timezone.utc)
    )

    compliance_session = SessionData(
        session_id="SESS-COMP-ANALYST-01",
        user_id="user-comp-uuid-003",
        username="analyst",
        role_id="ROLE_COMPLIANCE",
        role_name="Compliance",
        permissions=["aml:read", "alerts:write"],
        ip_address="192.168.1.30",
        login_time=datetime.now(timezone.utc)
    )

    admin_session = SessionData(
        session_id="SESS-ADMIN-ROOT-01",
        user_id="user-admin-uuid-004",
        username="admin",
        role_id="ROLE_ADMIN",
        role_name="Administrator",
        permissions=["system:admin"],
        ip_address="192.168.1.40",
        login_time=datetime.now(timezone.utc)
    )

    return {
        "db": mock_db,
        "conn": mock_conn,
        "cur": mock_cur,
        "audit": mock_audit,
        "auth": mock_auth,
        "sessions": {
            "customer": customer_session,
            "ops": ops_session,
            "compliance": compliance_session,
            "admin": admin_session
        }
    }


# =============================================================================
# 1. OPERATIONS CONTROLLER UNIT TESTS
# =============================================================================

class TestOperationsController:

    def test_operations_role_authorization_default_deny(self, mock_env):
        """Verifies that non-operations sessions (customer, compliance, unauthenticated) are rejected."""
        controller = OperationsController(
            db_adapter=mock_env["db"],
            audit_logger=mock_env["audit"],
            auth_controller=mock_env["auth"]
        )

        # 1. Unauthenticated / None session
        with pytest.raises(PermissionError, match="Unauthenticated request"):
            controller.get_kyc_queue(None)

        # 2. Customer session rejected
        cust_sess = mock_env["sessions"]["customer"]
        mock_env["auth"].validate_session.return_value = (True, cust_sess, "Active")
        with pytest.raises(PermissionError, match="not authorized for Operations portal"):
            controller.get_kyc_queue(cust_sess)

        with pytest.raises(PermissionError, match="not authorized for Operations portal"):
            controller.review_kyc(cust_sess, kyc_id="KYC-001", action="APPROVE")

        with pytest.raises(PermissionError, match="not authorized for Operations portal"):
            controller.search_customers(cust_sess, query="alice")

        # 3. Compliance session rejected
        comp_sess = mock_env["sessions"]["compliance"]
        mock_env["auth"].validate_session.return_value = (True, comp_sess, "Active")
        with pytest.raises(PermissionError, match="not authorized for Operations portal"):
            controller.get_support_queue(comp_sess)

        # 4. Operations session accepted
        ops_sess = mock_env["sessions"]["ops"]
        mock_env["auth"].validate_session.return_value = (True, ops_sess, "Active")
        mock_env["cur"].fetchall.return_value = []
        res = controller.get_kyc_queue(ops_sess)
        assert res == []

    def test_kyc_review_approval_legal_transition(self, mock_env):
        """Verifies legal transition: PENDING -> APPROVE updates record to VERIFIED and dispatches audit."""
        controller = OperationsController(
            db_adapter=mock_env["db"],
            audit_logger=mock_env["audit"],
            auth_controller=mock_env["auth"]
        )
        ops_sess = mock_env["sessions"]["ops"]
        mock_env["auth"].validate_session.return_value = (True, ops_sess, "Active")

        # Mock SELECT ... FOR UPDATE returning pending record
        mock_env["cur"].fetchone.side_effect = [
            {"kyc_id": "KYC-CH-01", "user_id": "uid-charlie", "document_type": "PASSPORT", "status": "PENDING"},
            {"kyc_id": "KYC-CH-01", "user_id": "uid-charlie", "document_type": "PASSPORT", "status": "VERIFIED", "verified_at": datetime.now(timezone.utc)}
        ]

        res = controller.review_kyc(ops_sess, kyc_id="KYC-CH-01", action="APPROVE", notes="Passport valid and clear")
        assert res["status"] == "VERIFIED"
        assert res["action"] == "APPROVE"
        assert res["reviewed_by"] == "ops_sarah"

        # Verify SQL row lock
        execute_calls = mock_env["cur"].execute.call_args_list
        assert any("FOR UPDATE" in str(c) for c in execute_calls)
        assert any("UPDATE kyc_records" in str(c) for c in execute_calls)

        # Verify audit dispatch
        mock_env["audit"].log_event.assert_called_once()
        audit_kwargs = mock_env["audit"].log_event.call_args.kwargs
        assert audit_kwargs["operation"] == "UPDATE"
        assert audit_kwargs["target_table"] == "kyc_records"
        assert audit_kwargs["new_value"]["status"] == "VERIFIED"
        assert audit_kwargs["new_value"]["reviewer"] == "ops_sarah"

    def test_kyc_review_rejection_legal_transition(self, mock_env):
        """Verifies legal transition: PENDING -> REJECT updates record to REJECTED."""
        controller = OperationsController(
            db_adapter=mock_env["db"],
            audit_logger=mock_env["audit"],
            auth_controller=mock_env["auth"]
        )
        ops_sess = mock_env["sessions"]["ops"]
        mock_env["auth"].validate_session.return_value = (True, ops_sess, "Active")

        mock_env["cur"].fetchone.side_effect = [
            {"kyc_id": "KYC-BAD-01", "user_id": "uid-bad", "document_type": "DRIVERS_LICENSE", "status": "PENDING"},
            {"kyc_id": "KYC-BAD-01", "user_id": "uid-bad", "document_type": "DRIVERS_LICENSE", "status": "REJECTED", "verified_at": datetime.now(timezone.utc)}
        ]

        res = controller.review_kyc(ops_sess, kyc_id="KYC-BAD-01", action="REJECT", notes="Illegible scan")
        assert res["status"] == "REJECTED"
        assert res["action"] == "REJECT"

    def test_kyc_review_invalid_state_and_action(self, mock_env):
        """Verifies rejection of invalid actions or illegal state transitions (already verified/rejected)."""
        controller = OperationsController(
            db_adapter=mock_env["db"],
            audit_logger=mock_env["audit"],
            auth_controller=mock_env["auth"]
        )
        ops_sess = mock_env["sessions"]["ops"]
        mock_env["auth"].validate_session.return_value = (True, ops_sess, "Active")

        # 1. Invalid action string
        with pytest.raises(ValueError, match="Invalid KYC review action"):
            controller.review_kyc(ops_sess, kyc_id="KYC-01", action="INVALID_ACTION")

        # 2. Record not found
        mock_env["cur"].fetchone.return_value = None
        with pytest.raises(ValueError, match="not found"):
            controller.review_kyc(ops_sess, kyc_id="KYC-GHOST", action="APPROVE")

        # 3. Already VERIFIED record cannot be transitioned
        mock_env["cur"].fetchone.return_value = {"kyc_id": "KYC-AL-01", "user_id": "uid-alice", "status": "VERIFIED"}
        with pytest.raises(ValueError, match="Invalid state transition.*VERIFIED.*Only PENDING"):
            controller.review_kyc(ops_sess, kyc_id="KYC-AL-01", action="REJECT")

        # 4. Already REJECTED record cannot be transitioned
        mock_env["cur"].fetchone.return_value = {"kyc_id": "KYC-BOB-01", "user_id": "uid-bob", "status": "REJECTED"}
        with pytest.raises(ValueError, match="Invalid state transition.*REJECTED.*Only PENDING"):
            controller.review_kyc(ops_sess, kyc_id="KYC-BOB-01", action="APPROVE")

    def test_kyc_queue_masks_sensitive_document_numbers(self, mock_env):
        """Verifies privacy requirement: Document numbers are masked in queue responses."""
        controller = OperationsController(
            db_adapter=mock_env["db"],
            audit_logger=mock_env["audit"],
            auth_controller=mock_env["auth"]
        )
        ops_sess = mock_env["sessions"]["ops"]
        mock_env["auth"].validate_session.return_value = (True, ops_sess, "Active")

        mock_env["cur"].fetchall.return_value = [
            {
                "kyc_id": "KYC-1", "user_id": "U1", "username": "alice", "full_name": "Alice Smith",
                "email": "alice@test.com", "phone_number": "555-1234", "document_type": "PASSPORT",
                "document_number": "PASS12345678", "status": "VERIFIED", "verified_at": None, "submitted_at": None
            }
        ]

        items = controller.get_kyc_queue(ops_sess)
        assert len(items) == 1
        assert items[0]["masked_document_number"] == "••••••••5678"

    def test_support_ticket_status_transitions(self, mock_env):
        """Verifies legal support ticket transitions, note appending, and rejection of invalid transitions."""
        controller = OperationsController(
            db_adapter=mock_env["db"],
            audit_logger=mock_env["audit"],
            auth_controller=mock_env["auth"]
        )
        ops_sess = mock_env["sessions"]["ops"]
        mock_env["auth"].validate_session.return_value = (True, ops_sess, "Active")

        # 1. Invalid status
        with pytest.raises(ValueError, match="Invalid ticket status"):
            controller.update_ticket_status(ops_sess, ticket_id="TCK-01", new_status="BOGUS")

        # 2. Transition OPEN -> IN_PROGRESS
        mock_env["cur"].fetchone.side_effect = [
            {"ticket_id": "TCK-01", "user_id": "U1", "status": "OPEN", "message": "Initial customer request"},
            {"ticket_id": "TCK-01", "user_id": "U1", "subject": "Help", "category": "GENERAL", "priority": "NORMAL", "status": "IN_PROGRESS", "message": "Updated", "updated_at": datetime.now(timezone.utc)}
        ]
        res = controller.update_ticket_status(ops_sess, ticket_id="TCK-01", new_status="IN_PROGRESS", resolution_notes="Assigned to Sarah")
        assert res["status"] == "IN_PROGRESS"
        mock_env["audit"].log_event.assert_called_once()

        # 3. Cannot transition CLOSED ticket directly to RESOLVED without re-opening
        mock_env["cur"].fetchone.side_effect = [
            {"ticket_id": "TCK-02", "user_id": "U2", "status": "CLOSED", "message": "Closed thread"}
        ]
        with pytest.raises(ValueError, match="Cannot transition ticket.*from CLOSED status directly to RESOLVED"):
            controller.update_ticket_status(ops_sess, ticket_id="TCK-02", new_status="RESOLVED")

    def test_customer_search_and_account_report_data_isolation(self, mock_env):
        """Verifies customer search & account report strictly excludes passwords and masks card PANs."""
        controller = OperationsController(
            db_adapter=mock_env["db"],
            audit_logger=mock_env["audit"],
            auth_controller=mock_env["auth"]
        )
        ops_sess = mock_env["sessions"]["ops"]
        mock_env["auth"].validate_session.return_value = (True, ops_sess, "Active")

        # 1. Search customer
        mock_env["cur"].fetchall.return_value = [
            {
                "user_id": "uid-alice", "username": "alice", "account_status": "ACTIVE",
                "registered_at": datetime.now(timezone.utc), "full_name": "Alice Smith",
                "email": "alice@test.com", "phone_number": "555-1234", "address": "123 Main St",
                "kyc_status": "VERIFIED", "total_bank_accounts": 2, "aggregate_balance": "15420.5000"
            }
        ]
        results = controller.search_customers(ops_sess, query="alice")
        assert len(results) == 1
        assert "password" not in results[0]
        assert "password_hash" not in results[0]
        assert results[0]["aggregate_balance"] == Decimal("15420.5000")

        # 2. Customer account report
        mock_env["cur"].fetchone.return_value = {
            "user_id": "uid-alice", "username": "alice", "status": "ACTIVE",
            "created_at": datetime.now(timezone.utc), "full_name": "Alice Smith",
            "email": "alice@test.com", "phone_number": "555-1234", "address": "123 Main St"
        }
        mock_env["cur"].fetchall.side_effect = [
            [{"account_id": "ACC-ALICE-01", "account_type": "CHECKING", "bank_name": "ETP Central", "ifsc_code": "ETP01", "balance": "10000.0000", "status": "ACTIVE", "created_at": None}],
            [{"card_id": "CRD-01", "card_type": "DEBIT", "card_last4": "4242", "card_network": "VISA", "expiry_date": "12/28", "status": "ACTIVE", "issued_at": None}],
            [{"kyc_id": "KYC-01", "document_type": "PASSPORT", "document_number": "P12345678", "status": "VERIFIED", "verified_at": None, "created_at": None}],
            [], # loans
            []  # transactions
        ]

        report = controller.get_customer_account_report(ops_sess, user_id="uid-alice")
        assert report["customer"]["username"] == "alice"
        assert "password" not in report["customer"]
        assert report["cards"][0]["masked_pan"] == "•••• •••• •••• 4242"
        assert report["kyc_records"][0]["masked_document_number"] == "••••••••5678"

        # 3. Prohibit direct balance alteration: Verify controller has no balance modification methods
        assert not hasattr(controller, "update_balance")
        assert not hasattr(controller, "set_balance")
        assert not hasattr(controller, "deposit")


# =============================================================================
# 2. COMPLIANCE & AML CONTROLLER UNIT TESTS
# =============================================================================

class TestComplianceController:

    def test_compliance_role_authorization_default_deny(self, mock_env):
        """Verifies non-compliance sessions (customer, operations, unauthenticated) are rejected."""
        controller = ComplianceController(
            db_adapter=mock_env["db"],
            audit_logger=mock_env["audit"],
            auth_controller=mock_env["auth"]
        )

        # 1. Unauthenticated / None session
        with pytest.raises(PermissionError, match="Unauthenticated request"):
            controller.get_fraud_alerts(None)

        # 2. Customer session rejected
        cust_sess = mock_env["sessions"]["customer"]
        mock_env["auth"].validate_session.return_value = (True, cust_sess, "Active")
        with pytest.raises(PermissionError, match="not authorized for Compliance portal"):
            controller.get_fraud_alerts(cust_sess)

        # 3. Operations session rejected
        ops_sess = mock_env["sessions"]["ops"]
        mock_env["auth"].validate_session.return_value = (True, ops_sess, "Active")
        with pytest.raises(PermissionError, match="not authorized for Compliance portal"):
            controller.triage_fraud_alert(ops_sess, alert_id="ALT-01", new_status="DISMISSED", resolution_notes="Reviewed")

        # 4. Compliance session accepted
        comp_sess = mock_env["sessions"]["compliance"]
        mock_env["auth"].validate_session.return_value = (True, comp_sess, "Active")
        mock_env["cur"].fetchall.return_value = []
        alerts = controller.get_fraud_alerts(comp_sess)
        assert alerts == []

    def test_compliance_fraud_alert_triage_legal_transitions(self, mock_env):
        """Verifies legal alert triage transitions, mandatory notes, and triage trail recording in JSONB."""
        controller = ComplianceController(
            db_adapter=mock_env["db"],
            audit_logger=mock_env["audit"],
            auth_controller=mock_env["auth"]
        )
        comp_sess = mock_env["sessions"]["compliance"]
        mock_env["auth"].validate_session.return_value = (True, comp_sess, "Active")

        # 1. Mandatory notes check
        with pytest.raises(ValueError, match="Resolution notes are mandatory"):
            controller.triage_fraud_alert(comp_sess, alert_id="ALT-01", new_status="UNDER_INVESTIGATION", resolution_notes="   ")

        # 2. Valid transition PENDING -> UNDER_INVESTIGATION
        mock_env["cur"].fetchone.side_effect = [
            {"alert_id": "ALT-01", "user_id": "U1", "rule_name": "RAPID_VELOCITY", "status": "PENDING", "details": {}},
            {"alert_id": "ALT-01", "transaction_id": "TX-01", "user_id": "U1", "rule_name": "RAPID_VELOCITY", "severity": "HIGH", "risk_score": 80, "details": {}, "status": "UNDER_INVESTIGATION", "created_at": None}
        ]
        res = controller.triage_fraud_alert(comp_sess, alert_id="ALT-01", new_status="UNDER_INVESTIGATION", resolution_notes="Investigating IP overlap")
        assert res["status"] == "UNDER_INVESTIGATION"

        # Check update call recorded triage trail in details JSON
        update_call = [c for c in mock_env["cur"].execute.call_args_list if "UPDATE fraud_alerts" in str(c)][0]
        updated_details_json = update_call[0][1][1]
        parsed_details = json.loads(updated_details_json)
        assert len(parsed_details["triage_history"]) == 1
        assert parsed_details["triage_history"][0]["from_status"] == "PENDING"
        assert parsed_details["triage_history"][0]["to_status"] == "UNDER_INVESTIGATION"
        assert parsed_details["triage_history"][0]["staff_username"] == "analyst"

        # 3. Terminal state (DISMISSED) cannot be modified directly
        mock_env["cur"].fetchone.side_effect = [
            {"alert_id": "ALT-02", "user_id": "U2", "rule_name": "HV", "status": "DISMISSED", "details": {}}
        ]
        with pytest.raises(ValueError, match="closed as 'DISMISSED' and cannot be modified"):
            controller.triage_fraud_alert(comp_sess, alert_id="ALT-02", new_status="CONFIRMED_FRAUD", resolution_notes="Reopening attempt")

    def test_synthetic_aml_screening_threshold_and_velocity_rules(self, mock_env):
        """Verifies synthetic AML prototype rules (threshold > $50k, velocity burst) and duplicate suppression."""
        controller = ComplianceController(
            db_adapter=mock_env["db"],
            audit_logger=mock_env["audit"],
            auth_controller=mock_env["auth"],
            high_value_threshold=Decimal("50000.0000")
        )
        comp_sess = mock_env["sessions"]["compliance"]
        mock_env["auth"].validate_session.return_value = (True, comp_sess, "Active")

        # Mock 2 transactions:
        # Tx 1: $75,000 (triggers HIGH_VALUE_THRESHOLD)
        # Tx 2: $100 with velocity burst (triggers RAPID_VELOCITY_BURST)
        now = datetime.now(timezone.utc)
        mock_env["cur"].fetchall.return_value = [
            {
                "transaction_id": "TX-HV-01", "sender_account_id": "ACC-01", "receiver_account_id": "ACC-02",
                "amount": "75000.0000", "transaction_type": "TRANSFER", "status": "COMPLETED",
                "timestamp": now, "sender_user_id": "U-DAVID", "sender_username": "david_flagged"
            },
            {
                "transaction_id": "TX-VEL-01", "sender_account_id": "ACC-01", "receiver_account_id": "ACC-03",
                "amount": "100.0000", "transaction_type": "TRANSFER", "status": "COMPLETED",
                "timestamp": now, "sender_user_id": "U-DAVID", "sender_username": "david_flagged"
            }
        ]

        # Fetchone side effects:
        # Tx 1 check duplicate: None (no existing alert) -> return inserted row
        # Tx 1 velocity check count: 1 (< 3, no velocity trigger)
        # Tx 2 threshold check: amount < 50k
        # Tx 2 velocity check count: 4 (>= 3, triggers velocity)
        # Tx 2 check duplicate: None -> return inserted row
        mock_env["cur"].fetchone.side_effect = [
            None, # duplicate check for TX-HV-01
            {"alert_id": "ALT-HV", "transaction_id": "TX-HV-01", "rule_name": "HIGH_VALUE_THRESHOLD", "severity": "HIGH", "status": "PENDING"},
            {"count": 1}, # velocity count for TX-HV-01
            {"count": 4}, # velocity count for TX-VEL-01
            None, # duplicate check for TX-VEL-01
            {"alert_id": "ALT-VEL", "transaction_id": "TX-VEL-01", "rule_name": "RAPID_VELOCITY_BURST", "severity": "CRITICAL", "status": "PENDING"}
        ]

        screening_result = controller.screen_transactions_for_aml(comp_sess)
        assert screening_result["status"] == "COMPLETED"
        assert screening_result["scanned_transactions"] == 2
        assert screening_result["new_alerts_created"] == 2
        assert "disclaimer" in screening_result
        assert "Synthetic AML Screening Prototype" in screening_result["disclaimer"]

    def test_synthetic_aml_duplicate_alert_suppression(self, mock_env):
        """Verifies that running screening again does not create duplicate alerts for existing events."""
        controller = ComplianceController(
            db_adapter=mock_env["db"],
            audit_logger=mock_env["audit"],
            auth_controller=mock_env["auth"],
            high_value_threshold=Decimal("50000.0000")
        )
        comp_sess = mock_env["sessions"]["compliance"]
        mock_env["auth"].validate_session.return_value = (True, comp_sess, "Active")

        now = datetime.now(timezone.utc)
        mock_env["cur"].fetchall.return_value = [
            {
                "transaction_id": "TX-HV-ALREADY-ALERTED", "sender_account_id": "ACC-01", "receiver_account_id": "ACC-02",
                "amount": "60000.0000", "transaction_type": "TRANSFER", "status": "COMPLETED",
                "timestamp": now, "sender_user_id": "U1", "sender_username": "alice"
            }
        ]

        # Duplicate check returns an existing alert row!
        mock_env["cur"].fetchone.side_effect = [
            {"alert_id": "EXISTING-ALT-01"}, # duplicate found!
            {"count": 1} # normal velocity
        ]

        res = controller.screen_transactions_for_aml(comp_sess)
        assert res["new_alerts_created"] == 0
        assert len(res["alerts"]) == 0

    def test_compliance_ledger_and_report_export(self, mock_env):
        """Verifies multi-dimensional ledger filtering and summary report aggregation."""
        controller = ComplianceController(
            db_adapter=mock_env["db"],
            audit_logger=mock_env["audit"],
            auth_controller=mock_env["auth"]
        )
        comp_sess = mock_env["sessions"]["compliance"]
        mock_env["auth"].validate_session.return_value = (True, comp_sess, "Active")

        # 1. Ledger filtering
        mock_env["cur"].fetchone.return_value = {"count": 1}
        mock_env["cur"].fetchall.return_value = [
            {
                "transaction_id": "TX-01", "sender_account_id": "ACC-1", "receiver_account_id": "ACC-2",
                "amount": "1500.0000", "transaction_type": "TRANSFER", "status": "COMPLETED",
                "timestamp": datetime.now(timezone.utc), "remarks": "Invoice", "reference_number": "REF1"
            }
        ]
        ledger = controller.get_compliance_ledger(
            comp_sess,
            start_date="2026-10-01",
            end_date="2026-10-23",
            min_amount=1000,
            max_amount=5000,
            status="COMPLETED"
        )
        assert ledger["total_count"] == 1
        assert ledger["transactions"][0]["amount"] == Decimal("1500.0000")

        # 2. Report summary
        mock_env["cur"].fetchone.side_effect = [
            {"total_txs": 45, "total_volume": "1250000.0000"}, # stats
            {"count": 3} # high value count
        ]
        mock_env["cur"].fetchall.return_value = [
            {"status": "PENDING", "count": 2},
            {"status": "DISMISSED", "count": 5}
        ]
        report = controller.export_compliance_report(comp_sess)
        assert report["monitored_transactions"] == 45
        assert report["total_settled_volume"] == Decimal("1250000.0000")
        assert report["high_value_transactions"] == 3
        assert report["alert_status_breakdown"]["PENDING"] == 2
        assert "Simulated prototype reporting" in report["regulatory_disclaimer"]


# =============================================================================
# 3. ADMINISTRATION CONTROLLER UNIT TESTS
# =============================================================================

class TestAdminController:

    def test_admin_role_authorization_default_deny(self, mock_env):
        """Verifies only Administrator role is permitted; Customer, Operations, Compliance are denied."""
        controller = AdminController(
            db_adapter=mock_env["db"],
            audit_logger=mock_env["audit"],
            auth_controller=mock_env["auth"]
        )

        # 1. Unauthenticated
        with pytest.raises(PermissionError, match="Unauthenticated request"):
            controller.get_users(None)

        # 2. Customer denied
        cust_sess = mock_env["sessions"]["customer"]
        mock_env["auth"].validate_session.return_value = (True, cust_sess, "Active")
        with pytest.raises(PermissionError, match="not authorized for Administration portal"):
            controller.get_users(cust_sess)

        # 3. Operations denied
        ops_sess = mock_env["sessions"]["ops"]
        mock_env["auth"].validate_session.return_value = (True, ops_sess, "Active")
        with pytest.raises(PermissionError, match="not authorized for Administration portal"):
            controller.suspend_user(ops_sess, user_id="U1", reason="Test")

        # 4. Compliance denied
        comp_sess = mock_env["sessions"]["compliance"]
        mock_env["auth"].validate_session.return_value = (True, comp_sess, "Active")
        with pytest.raises(PermissionError, match="not authorized for Administration portal"):
            controller.get_audit_logs(comp_sess)

        # 5. Administrator permitted
        admin_sess = mock_env["sessions"]["admin"]
        mock_env["auth"].validate_session.return_value = (True, admin_sess, "Active")
        mock_env["cur"].fetchall.return_value = []
        users = controller.get_users(admin_sess)
        assert users == []

    def test_admin_suspend_user_blocks_self_suspension(self, mock_env):
        """Verifies an active administrator cannot suspend their own user account."""
        controller = AdminController(
            db_adapter=mock_env["db"],
            audit_logger=mock_env["audit"],
            auth_controller=mock_env["auth"]
        )
        admin_sess = mock_env["sessions"]["admin"]
        mock_env["auth"].validate_session.return_value = (True, admin_sess, "Active")

        # Attempt to suspend own UUID
        with pytest.raises(ValueError, match="cannot suspend their own active account"):
            controller.suspend_user(admin_sess, user_id=admin_sess.user_id, reason="Accidental self-lockout")

    def test_admin_suspend_user_freezes_accounts_and_invalidates_sessions(self, mock_env):
        """Verifies customer suspension updates status, freezes bank accounts, and clears sessions."""
        controller = AdminController(
            db_adapter=mock_env["db"],
            audit_logger=mock_env["audit"],
            auth_controller=mock_env["auth"]
        )
        admin_sess = mock_env["sessions"]["admin"]
        mock_env["auth"].validate_session.return_value = (True, admin_sess, "Active")

        # User row returned by SELECT ... FOR UPDATE
        mock_env["cur"].fetchone.return_value = {
            "user_id": "uid-david",
            "username": "david_flagged",
            "status": "ACTIVE",
            "role_id": "R1"
        }
        mock_env["cur"].rowcount = 2 # 2 accounts frozen, 1 session deleted

        res = controller.suspend_user(admin_sess, user_id="uid-david", reason="Flagged by compliance triage")
        assert res["status"] == "SUSPENDED"
        assert res["username"] == "david_flagged"
        assert res["suspended_by"] == "admin"

        # Verify SQL statements executed
        calls = [str(c) for c in mock_env["cur"].execute.call_args_list]
        assert any("UPDATE users SET status = 'SUSPENDED'" in c for c in calls)
        assert any("UPDATE bank_accounts SET status = 'FROZEN'" in c for c in calls)
        assert any("DELETE FROM sessions WHERE user_id = %s" in c for c in calls)

        # Verify audit dispatch
        mock_env["audit"].log_event.assert_called_once()
        audit_kwargs = mock_env["audit"].log_event.call_args.kwargs
        assert audit_kwargs["operation"] == "UPDATE"
        assert audit_kwargs["target_table"] == "users"
        assert audit_kwargs["new_value"]["status"] == "SUSPENDED"
        assert audit_kwargs["new_value"]["reason"] == "Flagged by compliance triage"

    def test_admin_reactivate_user_unfreezes_accounts(self, mock_env):
        """Verifies customer reactivation restores status to ACTIVE and unfreezes accounts."""
        controller = AdminController(
            db_adapter=mock_env["db"],
            audit_logger=mock_env["audit"],
            auth_controller=mock_env["auth"]
        )
        admin_sess = mock_env["sessions"]["admin"]
        mock_env["auth"].validate_session.return_value = (True, admin_sess, "Active")

        # User currently SUSPENDED
        mock_env["cur"].fetchone.return_value = {
            "user_id": "uid-david",
            "username": "david_flagged",
            "status": "SUSPENDED"
        }
        mock_env["cur"].rowcount = 2

        res = controller.reactivate_user(admin_sess, user_id="uid-david", reason="Compliance cleared investigation")
        assert res["status"] == "ACTIVE"
        assert res["reactivated_by"] == "admin"

        calls = [str(c) for c in mock_env["cur"].execute.call_args_list]
        assert any("UPDATE users SET status = 'ACTIVE'" in c for c in calls)
        assert any("UPDATE bank_accounts SET status = 'ACTIVE'" in c for c in calls)

    def test_admin_audit_inspector_pagination_and_least_privilege(self, mock_env):
        """Verifies audit log inspection handles pagination and executes read-only SELECT queries."""
        controller = AdminController(
            db_adapter=mock_env["db"],
            audit_logger=mock_env["audit"],
            auth_controller=mock_env["auth"]
        )
        admin_sess = mock_env["sessions"]["admin"]
        mock_env["auth"].validate_session.return_value = (True, admin_sess, "Active")

        mock_env["cur"].fetchone.return_value = {"count": 128}
        mock_env["cur"].fetchall.return_value = [
            {
                "log_id": "LOG-01", "session_id": "S1", "user_id": "U1", "username": "admin",
                "operation": "UPDATE", "target_table": "users", "target_record_id": "U2",
                "old_value": {}, "new_value": {}, "timestamp": datetime.now(timezone.utc), "ip_address": "127.0.0.1"
            }
        ]

        result = controller.get_audit_logs(admin_sess, table_filter="users", limit=25, offset=50)
        assert result["total_count"] == 128
        assert result["limit"] == 25
        assert result["offset"] == 50
        assert len(result["audit_logs"]) == 1

        # Check queries: verify only SELECT queries executed on audit_logs
        executed_sqls = [str(c) for c in mock_env["cur"].execute.call_args_list]
        for sql in executed_sqls:
            assert "SELECT" in sql
            assert "UPDATE audit_logs" not in sql
            assert "DELETE FROM audit_logs" not in sql
            assert "TRUNCATE" not in sql

    def test_admin_safe_configuration_inspector_redacts_all_secrets(self, mock_env):
        """CRITICAL SECURITY TEST: Verifies configuration inspector redacts passwords, private keys, and tokens."""
        controller = AdminController(
            db_adapter=mock_env["db"],
            audit_logger=mock_env["audit"],
            auth_controller=mock_env["auth"]
        )
        admin_sess = mock_env["sessions"]["admin"]
        mock_env["auth"].validate_session.return_value = (True, admin_sess, "Active")

        cfg = controller.get_system_configuration(admin_sess)

        # 1. Approved non-secret settings are present
        assert "session_timeout_seconds" in cfg
        assert "password_hashing_algorithm" in cfg
        assert "high_value_transaction_threshold" in cfg
        assert "database_connection_target" in cfg
        assert "database_least_privilege" in cfg

        # 2. Critical secrets must NOT exist in the configuration dictionary
        sensitive_terms = ["DATABASE_PASSWORD", "ETP_JWT_SECRET", "ECDSA_PRIVATE_KEY", "REDIS_PASSWORD", "password_hash"]
        for term in sensitive_terms:
            assert term not in cfg, f"Secret term '{term}' was leaked as a key in config inspector!"

        # 3. Check values for leaked password strings
        serialized = json.dumps(cfg).lower()
        assert "password=" not in serialized
        assert "secret=" not in serialized
        assert "private_key" not in cfg

        # 4. Redacted fields list is explicitly documented
        assert "redacted_fields" in cfg
        assert "DATABASE_PASSWORD" in cfg["redacted_fields"]
        assert "ECDSA_PRIVATE_KEY" in cfg["redacted_fields"]
