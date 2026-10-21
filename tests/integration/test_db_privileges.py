import sys
import os
import pytest
import psycopg2
from psycopg2 import errors

# Add system_b_fintech to path to get DB config
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "../../system_b_fintech")))
from app.config import get_db_url

def test_etp_app_user_can_select_audit_logs():
    """Verify etp_app_user can query audit_logs for run_db_monitor and SOC."""
    conn = psycopg2.connect(get_db_url())
    with conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM audit_logs;")
        res = cur.fetchone()
        assert res is not None
        assert res[0] >= 0
    conn.close()

def test_etp_app_user_cannot_update_audit_logs():
    """Verify etp_app_user is prohibited from updating audit_logs."""
    conn = psycopg2.connect(get_db_url())
    with conn.cursor() as cur:
        with pytest.raises(errors.InsufficientPrivilege):
            cur.execute("UPDATE audit_logs SET operation = 'TAMPER' WHERE 1=0;")
    conn.close()

def test_etp_app_user_cannot_delete_audit_logs():
    """Verify etp_app_user is prohibited from deleting from audit_logs."""
    conn = psycopg2.connect(get_db_url())
    with conn.cursor() as cur:
        with pytest.raises(errors.InsufficientPrivilege):
            cur.execute("DELETE FROM audit_logs WHERE 1=0;")
    conn.close()

def test_etp_app_user_cannot_truncate_audit_logs():
    """Verify etp_app_user is prohibited from truncating audit_logs."""
    conn = psycopg2.connect(get_db_url())
    with conn.cursor() as cur:
        with pytest.raises(errors.InsufficientPrivilege):
            cur.execute("TRUNCATE audit_logs;")
    conn.close()

def test_cards_schema_has_masking_fields():
    """Verify cards table has card_last4 and card_network columns."""
    conn = psycopg2.connect(get_db_url())
    with conn.cursor() as cur:
        cur.execute("""
            SELECT column_name, data_type 
            FROM information_schema.columns 
            WHERE table_name = 'cards' AND column_name IN ('card_last4', 'card_network');
        """)
        cols = {row[0]: row[1] for row in cur.fetchall()}
        assert "card_last4" in cols
        assert "card_network" in cols
    conn.close()

def test_new_fintech_tables_exist():
    """Verify budgets, support_tickets, and fraud_alerts exist."""
    conn = psycopg2.connect(get_db_url())
    with conn.cursor() as cur:
        cur.execute("""
            SELECT table_name 
            FROM information_schema.tables 
            WHERE table_schema = 'public' 
              AND table_name IN ('budgets', 'support_tickets', 'fraud_alerts');
        """)
        tables = [row[0] for row in cur.fetchall()]
        assert "budgets" in tables
        assert "support_tickets" in tables
        assert "fraud_alerts" in tables
    conn.close()

def test_new_performance_indexes_exist():
    """Verify all 19 non-unique performance indexes exist."""
    expected_indexes = [
        "idx_users_role",
        "idx_user_profiles_user",
        "idx_kyc_user",
        "idx_bank_accounts_user",
        "idx_wallets_user",
        "idx_beneficiaries_user",
        "idx_cards_user",
        "idx_loans_user",
        "idx_investments_user",
        "idx_sip_records_investment",
        "idx_bill_payments_user",
        "idx_notifications_user_read",
        "idx_sessions_user_status",
        "idx_transactions_sender_time",
        "idx_transactions_receiver_time",
        "idx_budgets_user_month",
        "idx_support_tickets_user",
        "idx_fraud_alerts_user",
        "idx_audit_logs_lookup"
    ]
    conn = psycopg2.connect(get_db_url())
    with conn.cursor() as cur:
        cur.execute("SELECT indexname FROM pg_indexes WHERE schemaname = 'public' AND indexname LIKE 'idx_%';")
        actual_indexes = [row[0] for row in cur.fetchall()]
        for idx in expected_indexes:
            assert idx in actual_indexes, f"Missing expected index: {idx}"
    conn.close()
