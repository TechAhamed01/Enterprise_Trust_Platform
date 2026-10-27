"""
Integration & Regression Tests for Operations KYC & Support Queue (Phase 15)
Validates query correctness, nullable field handling, empty results,
schema column compatibility, and OperationsView widget data loading.
"""

import sys
import os
import pytest
import tkinter as tk
from datetime import datetime, timezone
from psycopg2.extras import RealDictCursor

# Path setup
root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
sys.path.insert(0, os.path.join(root_dir, "system_b_fintech"))
from app.config import get_db_url
from app.db.connection import DatabaseAdapter
from app.controllers.auth_controller import SessionData
from app.ui.views.operations_view import OperationsView

import time

@pytest.fixture
def tk_root():
    """Provides isolated, withdrawn Tkinter root window for GUI widget tests with bounded retry."""
    root = None
    for attempt in range(3):
        try:
            root = tk.Tk()
            break
        except tk.TclError:
            time.sleep(0.2)
    if root is None:
        root = tk.Tk()
    root.withdraw()
    yield root
    try:
        root.destroy()
    except Exception:
        pass

@pytest.fixture
def ops_session():
    """Provides a synthetic Operations Specialist session context."""
    return SessionData(
        session_id="SESS-OPS-TEST-01",
        user_id="user-ops-uuid",
        username="ops_sarah",
        role_id="ROLE_OPERATIONS",
        role_name="Operations",
        permissions=["kyc:review", "support:manage"],
        ip_address="127.0.0.1",
        login_time=datetime.now(timezone.utc)
    )

def test_regression_kyc_records_has_created_at_column():
    """Regression test: Verifies kyc_records table in PostgreSQL possesses created_at column."""
    db = DatabaseAdapter()
    with db.get_connection() as conn:
        with conn.cursor() as cur:
            cur.execute("""
                SELECT column_name, data_type 
                FROM information_schema.columns 
                WHERE table_name = 'kyc_records' AND column_name = 'created_at';
            """)
            row = cur.fetchone()
            assert row is not None, "Column 'created_at' does not exist on table 'kyc_records'!"
            assert "timestamp" in row[1].lower()

def test_operations_kyc_query_execution():
    """Verifies that the Operations KYC query executes cleanly and returns expected records."""
    db = DatabaseAdapter()
    with db.get_connection() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("""
                SELECT k.kyc_id, u.username, p.full_name, k.document_type, k.document_number, k.status,
                       COALESCE(k.created_at, k.verified_at, u.created_at) AS submitted_at
                FROM kyc_records k
                JOIN users u ON k.user_id = u.user_id
                LEFT JOIN user_profiles p ON u.user_id = p.user_id
                ORDER BY COALESCE(k.created_at, k.verified_at, u.created_at) DESC;
            """)
            rows = cur.fetchall()
            assert len(rows) >= 4, f"Expected at least 4 seeded KYC records, got {len(rows)}"

            usernames = [r["username"] for r in rows]
            assert "alice" in usernames
            assert "bob" in usernames
            assert "charlie" in usernames
            assert "david_flagged" in usernames

            # Charlie is PENDING, should have submitted_at timestamp
            charlie_record = next(r for r in rows if r["username"] == "charlie")
            assert charlie_record["status"] == "PENDING"
            assert charlie_record["submitted_at"] is not None
            assert isinstance(charlie_record["submitted_at"], datetime)

def test_operations_kyc_query_handles_nullable_fields():
    """Verifies that records with NULL full_name or verified_at do not cause query or formatting errors."""
    db = DatabaseAdapter()
    with db.get_connection() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("""
                SELECT k.kyc_id, u.username, p.full_name, k.document_type, k.document_number, k.status,
                       COALESCE(k.created_at, k.verified_at, u.created_at) AS submitted_at
                FROM kyc_records k
                JOIN users u ON k.user_id = u.user_id
                LEFT JOIN user_profiles p ON u.user_id = p.user_id
                WHERE k.status = 'PENDING';
            """)
            rows = cur.fetchall()
            assert len(rows) >= 1
            for r in rows:
                raw_ts = r.get("submitted_at")
                formatted_ts = raw_ts.strftime("%Y-%m-%d %H:%M") if raw_ts else "N/A"
                assert formatted_ts != ""
                full_name = r.get("full_name") or "N/A"
                assert isinstance(full_name, str)

def test_operations_kyc_query_empty_results():
    """Verifies that query with 0 matching rows returns empty list without error."""
    db = DatabaseAdapter()
    with db.get_connection() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("""
                SELECT k.kyc_id, u.username, p.full_name, k.document_type, k.document_number, k.status,
                       COALESCE(k.created_at, k.verified_at, u.created_at) AS submitted_at
                FROM kyc_records k
                JOIN users u ON k.user_id = u.user_id
                LEFT JOIN user_profiles p ON u.user_id = p.user_id
                WHERE k.document_number = 'NON_EXISTENT_DOC_NUM_9999';
            """)
            rows = cur.fetchall()
            assert rows == []

def test_operations_support_tickets_query():
    """Verifies support tickets query returns active tickets with customer usernames."""
    db = DatabaseAdapter()
    with db.get_connection() as conn:
        with conn.cursor(cursor_factory=RealDictCursor) as cur:
            cur.execute("""
                SELECT t.ticket_id, u.username, t.subject, t.category, t.priority, t.status, t.created_at
                FROM support_tickets t
                JOIN users u ON t.user_id = u.user_id
                ORDER BY t.created_at DESC;
            """)
            rows = cur.fetchall()
            assert len(rows) >= 2
            usernames = [r["username"] for r in rows]
            assert "alice" in usernames
            assert "charlie" in usernames
            for r in rows:
                assert r["created_at"] is not None
                assert isinstance(r["created_at"], datetime)

def test_operations_view_widget_load_data(tk_root, ops_session):
    """Verifies OperationsView widget instantiates, connects to database, and loads rows into Treeviews without error."""
    view = OperationsView(tk_root, session=ops_session)
    view.pack()
    view.update_idletasks()

    # Verify KYC treeview populated
    kyc_children = view.tree_kyc.get_children()
    assert len(kyc_children) >= 4, f"Expected >= 4 items in tree_kyc, got {len(kyc_children)}"

    # Verify support tickets treeview populated
    ticket_children = view.tree_tickets.get_children()
    assert len(ticket_children) >= 2, f"Expected >= 2 items in tree_tickets, got {len(ticket_children)}"
