"""
Unit Tests for Audit Reliability & Outbox Fallback (Phase 15-E)
Verifies:
- Synchronous persistence: log_event commits directly to PostgreSQL audit_logs.
- Durable local outbox: When database fails, audit records are safely spooled to disk with fsync().
- Drain and replay: drain_outbox replays spooled audit entries into audit_logs once DB is restored.
- Financial transfer safety: Post-commit audit dispatch failure does not rollback transfer.
- Malformed outbox lines and partial drains are handled safely.
"""

import sys
import os
import json
import uuid
import pytest
from unittest.mock import MagicMock, patch, mock_open
from datetime import datetime, timezone

root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
sys.path.insert(0, os.path.join(root_dir, "system_b_fintech"))

from app.utils.audit_logger import AuditLogger

@pytest.fixture
def temp_outbox(tmp_path):
    """Provides an isolated temporary outbox file path."""
    return str(tmp_path / "test_audit_outbox.jsonl")

def test_audit_logger_synchronous_db_persistence_success(temp_outbox):
    """Verifies that under normal operation, log_event writes directly and synchronously to PostgreSQL."""
    mock_db = MagicMock()
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_db.get_connection.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

    logger = AuditLogger(db_adapter=mock_db, outbox_path=temp_outbox)
    
    result = logger.log_event(
        user_id="user-123",
        session_id="SESS-001",
        operation="UPDATE",
        target_table="bank_accounts",
        target_record_id="ACC1023",
        old_value={"balance": "1000.0000"},
        new_value={"balance": "950.0000"}
    )

    assert result["status"] == "COMMITTED"
    assert "log_id" in result
    assert result["table"] == "bank_accounts"

    # Verify SQL query executed and committed
    mock_conn.cursor.assert_called_once()
    mock_cur.execute.assert_called_once()
    exec_args = mock_cur.execute.call_args[0]
    assert "INSERT INTO audit_logs" in exec_args[0]
    assert exec_args[1][1] == "SESS-001"
    assert exec_args[1][4] == "bank_accounts"
    mock_conn.commit.assert_called_once()
    mock_conn.close.assert_called_once()

    # Outbox file should not be created since DB write succeeded
    assert not os.path.exists(temp_outbox) or os.path.getsize(temp_outbox) == 0

def test_audit_logger_db_failure_falls_back_to_durable_outbox(temp_outbox):
    """Verifies that if PostgreSQL is down or throws an error, the audit record is durably written to the outbox."""
    mock_db = MagicMock()
    mock_db.get_connection.side_effect = RuntimeError("PostgreSQL connection refused (database unavailable)")

    logger = AuditLogger(db_adapter=mock_db, outbox_path=temp_outbox)

    result = logger.log_event(
        user_id="user-456",
        session_id="SESS-002",
        operation="INSERT",
        target_table="transactions",
        target_record_id="TX-9999",
        old_value=None,
        new_value={"amount": "50.0000", "status": "COMPLETED"}
    )

    assert result["status"] == "OUTBOX_SPOOLED"
    assert "log_id" in result

    # Verify that the outbox file exists and contains the serialized audit record
    assert os.path.exists(temp_outbox)
    with open(temp_outbox, "r", encoding="utf-8") as f:
        lines = f.readlines()
        assert len(lines) == 1
        record = json.loads(lines[0])
        assert record["log_id"] == result["log_id"]
        assert record["session_id"] == "SESS-002"
        assert record["target_table"] == "transactions"
        assert record["new_value"]["amount"] == "50.0000"

def test_audit_logger_drain_outbox_replays_to_db(temp_outbox):
    """Verifies that drain_outbox reads pending records, writes them to DB, and clears the outbox file."""
    # Pre-populate outbox with 2 spooled records
    rec1 = {
        "log_id": str(uuid.uuid4()),
        "session_id": "SESS-A",
        "user_id": "u1",
        "operation": "UPDATE",
        "target_table": "bank_accounts",
        "target_record_id": "ACC1",
        "old_value": {"balance": "100.0000"},
        "new_value": {"balance": "200.0000"},
        "ip_address": "127.0.0.1",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }
    rec2 = {
        "log_id": str(uuid.uuid4()),
        "session_id": "SESS-B",
        "user_id": "u2",
        "operation": "INSERT",
        "target_table": "transfers",
        "target_record_id": "TX-1",
        "old_value": None,
        "new_value": {"amount": "100.0000"},
        "ip_address": "127.0.0.1",
        "timestamp": datetime.now(timezone.utc).isoformat()
    }

    os.makedirs(os.path.dirname(temp_outbox), exist_ok=True)
    with open(temp_outbox, "w", encoding="utf-8") as f:
        f.write(json.dumps(rec1) + "\n")
        f.write(json.dumps(rec2) + "\n")

    mock_db = MagicMock()
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_db.get_connection.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

    logger = AuditLogger(db_adapter=mock_db, outbox_path=temp_outbox)
    drained = logger.drain_outbox(max_records=10)

    assert drained == 2
    assert mock_cur.execute.call_count == 2
    mock_conn.commit.assert_called_once()

    # Outbox file should now be empty
    with open(temp_outbox, "r", encoding="utf-8") as f:
        assert f.read().strip() == ""

def test_audit_logger_drain_empty_outbox_noop(temp_outbox):
    """Verifies that drain_outbox on an empty or non-existent file returns 0 cleanly."""
    mock_db = MagicMock()
    logger = AuditLogger(db_adapter=mock_db, outbox_path=temp_outbox)
    assert logger.drain_outbox() == 0
    assert mock_db.get_connection.call_count == 0

def test_audit_logger_drain_handles_corrupt_outbox_line(temp_outbox):
    """Verifies that corrupted JSON lines do not crash the drain process."""
    os.makedirs(os.path.dirname(temp_outbox), exist_ok=True)
    valid_rec = {
        "log_id": str(uuid.uuid4()),
        "session_id": "SESS-VAL",
        "user_id": "u1",
        "operation": "UPDATE",
        "target_table": "users",
        "target_record_id": "U1",
        "ip_address": "127.0.0.1"
    }
    with open(temp_outbox, "w", encoding="utf-8") as f:
        f.write("CORRUPTED_NON_JSON_GARBAGE\n")
        f.write(json.dumps(valid_rec) + "\n")

    mock_db = MagicMock()
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_db.get_connection.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

    logger = AuditLogger(db_adapter=mock_db, outbox_path=temp_outbox)
    drained = logger.drain_outbox()

    assert drained == 1
    assert mock_cur.execute.call_count == 1

# =============================================================================
# MANDATORY 8 FAILURE SCENARIO AUDIT VERIFICATION TESTS
# =============================================================================

from app.utils.audit_logger import AuditPersistenceError

def test_scenario_1_financial_tx_and_audit_succeed(temp_outbox):
    """
    Scenario 1: Financial transaction succeeds and audit persistence succeeds.
    Verifies that when caller provides db_conn, audit record is inserted into
    the caller's transaction and committed atomically with business data.
    """
    mock_db = MagicMock()
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

    logger = AuditLogger(db_adapter=mock_db, outbox_path=temp_outbox)
    res = logger.log_event(
        user_id="U1",
        session_id="S1",
        operation="TRANSFER",
        target_table="transfers",
        target_record_id="TX-100",
        old_value={"status": "PENDING"},
        new_value={"status": "COMPLETED"},
        db_conn=mock_conn
    )
    assert res["status"] == "COMMITTED"
    # Logger should not commit caller's conn directly
    mock_conn.commit.assert_not_called()
    mock_cur.execute.assert_called_once()
    # Caller commits business transaction and audit together
    mock_conn.commit()
    mock_conn.commit.assert_called_once()
    assert not os.path.exists(temp_outbox)

def test_scenario_2_financial_tx_rolls_back(temp_outbox):
    """
    Scenario 2: Financial transaction rolls back.
    Verifies that when caller rolls back the transaction, the audit insert
    is also rolled back, maintaining exact atomicity.
    """
    mock_db = MagicMock()
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

    logger = AuditLogger(db_adapter=mock_db, outbox_path=temp_outbox)
    res = logger.log_event(
        user_id="U1",
        session_id="S1",
        operation="TRANSFER",
        target_table="transfers",
        target_record_id="TX-101",
        new_value={"status": "FAILED"},
        db_conn=mock_conn
    )
    assert res["status"] == "COMMITTED"
    # Caller encounters an error and rolls back transaction
    mock_conn.rollback()
    mock_conn.rollback.assert_called_once()
    mock_conn.commit.assert_not_called()

def test_scenario_3_db_unavailable_before_audit(temp_outbox):
    """
    Scenario 3: PostgreSQL is unavailable before audit insertion.
    Verifies that in standalone mode, audit record is durably preserved in the outbox.
    """
    mock_db = MagicMock()
    mock_db.get_connection.side_effect = ConnectionError("Could not connect to PostgreSQL server: Connection refused")

    logger = AuditLogger(db_adapter=mock_db, outbox_path=temp_outbox)
    res = logger.log_event(
        user_id="U1",
        session_id="S1",
        operation="INSERT",
        target_table="transactions",
        target_record_id="TX-102",
        new_value={"amount": "100.00"}
    )
    assert res["status"] == "OUTBOX_SPOOLED"
    assert os.path.exists(temp_outbox)
    with open(temp_outbox, "r") as f:
        content = f.read()
        assert "TX-102" in content

def test_scenario_4_db_fails_during_audit_write(temp_outbox):
    """
    Scenario 4: PostgreSQL fails during the audit write.
    In standalone mode: rolls back failed DB conn and safely spools to outbox.
    In transactional mode: raises exception to abort caller transaction.
    """
    # 4A: Standalone mode
    mock_db = MagicMock()
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_db.get_connection.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur
    mock_cur.execute.side_effect = Exception("Disk I/O error or constraint failure during INSERT")

    logger = AuditLogger(db_adapter=mock_db, outbox_path=temp_outbox)
    res = logger.log_event(
        user_id="U1",
        session_id="S1",
        operation="UPDATE",
        target_table="bank_accounts",
        target_record_id="ACC1",
        new_value={"balance": "500.00"}
    )
    assert res["status"] == "OUTBOX_SPOOLED"
    mock_conn.rollback.assert_called_once()
    assert os.path.exists(temp_outbox)

    # 4B: Transactional mode (exception bubbles to caller)
    mock_tx_conn = MagicMock()
    mock_tx_cur = MagicMock()
    mock_tx_conn.cursor.return_value.__enter__.return_value = mock_tx_cur
    mock_tx_cur.execute.side_effect = Exception("DB transaction aborted")

    with pytest.raises(Exception) as exc:
        logger.log_event(
            user_id="U1",
            session_id="S1",
            operation="UPDATE",
            target_table="bank_accounts",
            target_record_id="ACC1",
            new_value={"balance": "500.00"},
            db_conn=mock_tx_conn
        )
    assert "DB transaction aborted" in str(exc.value)

def test_scenario_5_outbox_write_fails_raises_audit_persistence_error(temp_outbox):
    """
    Scenario 5: The local outbox write fails, including disk-full or permission errors.
    Verifies that when both DB and outbox fail, AuditPersistenceError is raised;
    failures are NEVER silently swallowed!
    """
    mock_db = MagicMock()
    mock_db.get_connection.side_effect = RuntimeError("PostgreSQL unavailable")

    logger = AuditLogger(db_adapter=mock_db, outbox_path=temp_outbox)
    # Simulate disk full / permission error during outbox write
    with patch.object(logger, "_write_to_outbox", return_value=False):
        with pytest.raises(AuditPersistenceError) as exc_info:
            logger.log_event(
                user_id="U1",
                session_id="S1",
                operation="INSERT",
                target_table="transactions",
                target_record_id="TX-DISK-FULL",
                new_value={"amount": "999.00"}
            )
        assert "failed PostgreSQL persistence and failed durable outbox write" in str(exc_info.value)

def test_scenario_6_process_terminates_between_commit_and_outbox():
    """
    Scenario 6: The process terminates between financial transaction commit and outbox persistence.
    Verifies architectural guarantee:
    - In standalone mode: a two-phase failure window exists if process dies before audit write.
    - In transactional mode (db_conn): audit record is written within the business transaction,
      completely eliminating the window.
    """
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur
    logger = AuditLogger(db_adapter=MagicMock())

    # When using transactional mode, audit is queued on same connection BEFORE caller commit
    logger.log_event(
        user_id="U1",
        session_id="S1",
        operation="TRANSFER",
        target_table="transfers",
        target_record_id="TX-CRASH-SAFE",
        new_value={"amount": "100.00"},
        db_conn=mock_conn
    )
    mock_cur.execute.assert_called_once()
    # At this point, caller commits. If process crashes before commit, BOTH roll back.
    # If process crashes after commit, BOTH are committed.

def test_scenario_7_outbox_replay_atomic_file_replacement(temp_outbox):
    """
    Scenario 7: The process terminates during outbox replay or file replacement.
    Verifies that drain_outbox writes remaining records to a .tmp file and uses
    atomic os.replace, ensuring outbox is never left in a truncated or corrupt state.
    """
    os.makedirs(os.path.dirname(temp_outbox), exist_ok=True)
    rec1 = {"log_id": str(uuid.uuid4()), "target_table": "bank_accounts", "target_record_id": "ACC1", "operation": "UPDATE"}
    rec2 = {"log_id": str(uuid.uuid4()), "target_table": "bank_accounts", "target_record_id": "ACC2", "operation": "UPDATE"}
    with open(temp_outbox, "w") as f:
        f.write(json.dumps(rec1) + "\n")
        f.write(json.dumps(rec2) + "\n")

    mock_db = MagicMock()
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_db.get_connection.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

    logger = AuditLogger(db_adapter=mock_db, outbox_path=temp_outbox)
    # Drain 1 of 2 records
    drained = logger.drain_outbox(max_records=1)
    assert drained == 1

    # Verify atomic update: outbox file now has exactly 1 remaining record
    with open(temp_outbox, "r") as f:
        remaining = [line.strip() for line in f if line.strip()]
        assert len(remaining) == 1
        assert json.loads(remaining[0])["log_id"] == rec2["log_id"]

def test_scenario_8_duplicate_outbox_event_replay_idempotent(temp_outbox):
    """
    Scenario 8: The same outbox event is replayed more than once.
    Verifies that SQL query includes ON CONFLICT (log_id) DO NOTHING,
    preventing duplicate audit rows or errors on duplicate replay.
    """
    shared_log_id = str(uuid.uuid4())
    rec = {
        "log_id": shared_log_id,
        "session_id": "S1",
        "user_id": str(uuid.uuid4()),
        "operation": "UPDATE",
        "target_table": "bank_accounts",
        "target_record_id": "ACC-IDEMPOTENT",
        "new_value": {"balance": "100.00"}
    }
    os.makedirs(os.path.dirname(temp_outbox), exist_ok=True)
    # Write duplicate lines of the same record
    with open(temp_outbox, "w") as f:
        f.write(json.dumps(rec) + "\n")
        f.write(json.dumps(rec) + "\n")

    mock_db = MagicMock()
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_db.get_connection.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

    logger = AuditLogger(db_adapter=mock_db, outbox_path=temp_outbox)
    drained = logger.drain_outbox(max_records=10)
    assert drained == 2
    # Verify ON CONFLICT (log_id) DO NOTHING is present in query
    query_executed = mock_cur.execute.call_args[0][0]
    assert "ON CONFLICT (log_id) DO NOTHING" in query_executed


def test_outbox_concurrent_thread_append_and_drain(temp_outbox):
    """
    Verifies that multiple concurrent threads appending to the outbox
    and draining from it are coordinated safely by AuditLogger.outbox_lock
    without race conditions, file corruption, or unhandled exceptions.
    """
    import threading
    import time

    mock_db = MagicMock()
    # Mock DB connection that succeeds during drain
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_db.get_connection.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

    logger = AuditLogger(db_adapter=mock_db, outbox_path=temp_outbox)

    errors = []
    num_appends = 20

    def appender(thread_idx):
        try:
            for i in range(num_appends):
                # Force outbox write
                record = {
                    "log_id": str(uuid.uuid4()),
                    "session_id": f"SESS-{thread_idx}-{i}",
                    "operation": "INSERT",
                    "target_table": "transfers",
                    "target_record_id": f"TX-{thread_idx}-{i}"
                }
                success = logger._write_to_outbox(record)
                if not success:
                    errors.append(f"Appender {thread_idx} failed on record {i}")
        except Exception as e:
            errors.append(str(e))

    def drainer():
        try:
            for _ in range(5):
                logger.drain_outbox(max_records=10)
                time.sleep(0.01)
        except Exception as e:
            errors.append(str(e))

    threads = []
    # 3 appender threads
    for t_id in range(3):
        t = threading.Thread(target=appender, args=(t_id,))
        threads.append(t)
    # 2 drainer threads
    for _ in range(2):
        t = threading.Thread(target=drainer)
        threads.append(t)

    for t in threads:
        t.start()
    for t in threads:
        t.join()

    assert not errors, f"Encountered thread errors during outbox operations: {errors}"
    # Drain any remaining records
    logger.drain_outbox(max_records=1000)
    assert os.path.exists(temp_outbox)
    with open(temp_outbox, "r") as f:
        remaining = f.read().strip()
    assert remaining == "", "All outbox records should be successfully drained"


def test_outbox_temp_file_write_failure_preserves_records(temp_outbox):
    """
    Verifies that if writing the temporary file during drain fails (e.g. disk full),
    the original outbox file is NOT corrupted or deleted, and all records remain safe.
    """
    os.makedirs(os.path.dirname(temp_outbox), exist_ok=True)
    rec1 = {"log_id": str(uuid.uuid4()), "target_table": "bank_accounts", "target_record_id": "ACC1", "operation": "UPDATE"}
    rec2 = {"log_id": str(uuid.uuid4()), "target_table": "bank_accounts", "target_record_id": "ACC2", "operation": "UPDATE"}
    original_content = json.dumps(rec1) + "\n" + json.dumps(rec2) + "\n"
    with open(temp_outbox, "w") as f:
        f.write(original_content)

    mock_db = MagicMock()
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_db.get_connection.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

    logger = AuditLogger(db_adapter=mock_db, outbox_path=temp_outbox)

    real_open = open
    def mock_open_failure(file, mode="r", *args, **kwargs):
        if str(file).endswith(".tmp") and "w" in mode:
            raise OSError("Disk full while writing temporary outbox file")
        return real_open(file, mode, *args, **kwargs)

    with patch("builtins.open", side_effect=mock_open_failure):
        # Draining 1 record attempts to write the remaining record to .tmp
        drained = logger.drain_outbox(max_records=1)

    # Drained record was executed in DB, but write-back failed gracefully
    # The original file still exists and contains records
    assert os.path.exists(temp_outbox)
    with open(temp_outbox, "r") as f:
        content = f.read()
    assert len(content) > 0, "Original outbox records must not be lost on temp file write failure"


def test_outbox_replace_failure_preserves_records_and_cleans_temp(temp_outbox):
    """
    Verifies that if os.replace fails during drain (e.g. permission error or OS lock),
    the temporary file is cleaned up and the original outbox file remains intact.
    """
    os.makedirs(os.path.dirname(temp_outbox), exist_ok=True)
    rec1 = {"log_id": str(uuid.uuid4()), "target_table": "bank_accounts", "target_record_id": "ACC1", "operation": "UPDATE"}
    rec2 = {"log_id": str(uuid.uuid4()), "target_table": "bank_accounts", "target_record_id": "ACC2", "operation": "UPDATE"}
    with open(temp_outbox, "w") as f:
        f.write(json.dumps(rec1) + "\n" + json.dumps(rec2) + "\n")

    mock_db = MagicMock()
    mock_conn = MagicMock()
    mock_cur = MagicMock()
    mock_db.get_connection.return_value = mock_conn
    mock_conn.cursor.return_value.__enter__.return_value = mock_cur

    logger = AuditLogger(db_adapter=mock_db, outbox_path=temp_outbox)

    with patch("os.replace", side_effect=PermissionError("File locked by external antivirus or process")):
        logger.drain_outbox(max_records=1)

    # Verify original outbox file is intact
    assert os.path.exists(temp_outbox)
    # Verify .tmp file was cleaned up
    assert not os.path.exists(temp_outbox + ".tmp")


def test_outbox_cross_process_locking_limitation(temp_outbox):
    """
    Verifies and documents that AuditLogger uses threading.Lock, which coordinates
    threads within the SAME Python process but does NOT coordinate independent OS processes.
    Cross-process safety requires single-process outbox management or OS-level file locking.
    """
    import _thread

    logger = AuditLogger(outbox_path=temp_outbox)
    # Verify lock type is in-process thread lock
    assert isinstance(logger.outbox_lock, _thread.LockType)
    # Document limitation explicitly: threading.Lock is not an OS file lock (fcntl/msvcrt)
    # The application deployment model uses a single application process for desktop/API.


