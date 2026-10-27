"""
Unit Tests for Monitoring Alert Deduplication & Fingerprinting (Phase 15-E)
Verifies:
- Fingerprint stability: Same discrepancy produces identical deterministic fingerprint.
- Material change detection: Changed balance or state produces a new distinct fingerprint.
- AlertEngine deduplication: Repeated calls for the same fingerprint update count and timestamp without creating duplicate incidents.
- Cooldown re-alerting: Re-alerts when configured cooldown period elapses.
- Multi-account isolation: Discrepancy on Account A does not suppress an incident on Account B.
- DatabaseMonitor client throttling: Exact Decimal balance comparison and client-side suppression of repeated polling.
"""

import sys
import os
import time
import pytest
from decimal import Decimal
from unittest.mock import MagicMock, patch

root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)
scripts_dir = os.path.join(root_dir, "scripts")
if scripts_dir not in sys.path:
    sys.path.insert(0, scripts_dir)

from system_a_trust_core.app.services.alert_engine import AlertEngine
from run_db_monitor import DatabaseMonitor

@pytest.fixture(autouse=True)
def isolate_alert_engine():
    """Ensures AlertEngine unit tests run against clean in-memory state without interference from persistent Redis."""
    from system_a_trust_core.app.services.redis_adapter import redis_client
    orig_client = redis_client.client
    redis_client.client = None
    yield
    redis_client.client = orig_client

def test_fingerprint_deterministic_stability():
    """Verifies that identical discrepancy parameters always produce the exact same fingerprint."""
    engine = AlertEngine()
    fp1 = engine.compute_fingerprint(
        table="bank_accounts",
        record_id="ACC1023",
        expected_state={"balance": "1000.0000"},
        current_state={"balance": "9999.0000"}
    )
    fp2 = engine.compute_fingerprint(
        table="bank_accounts",
        record_id="ACC1023",
        expected_state={"balance": "1000.0000"},
        current_state={"balance": "9999.0000"}
    )
    assert fp1 == fp2
    assert len(fp1) == 64
    assert isinstance(fp1, str)

def test_fingerprint_changes_when_discrepancy_materially_changes():
    """Verifies that a different balance or state produces a distinct fingerprint."""
    engine = AlertEngine()
    fp_base = engine.compute_fingerprint(
        table="bank_accounts",
        record_id="ACC1023",
        expected_state={"balance": "1000.0000"},
        current_state={"balance": "9999.0000"}
    )
    fp_changed_val = engine.compute_fingerprint(
        table="bank_accounts",
        record_id="ACC1023",
        expected_state={"balance": "1000.0000"},
        current_state={"balance": "15000.0000"} # Material balance change
    )
    fp_other_acc = engine.compute_fingerprint(
        table="bank_accounts",
        record_id="ACC2045", # Different account
        expected_state={"balance": "1000.0000"},
        current_state={"balance": "9999.0000"}
    )

    assert fp_base != fp_changed_val
    assert fp_base != fp_other_acc

def test_alert_engine_deduplicates_repeated_polling_alerts():
    """Verifies that second poll for the same discrepancy updates existing incident rather than duplicating."""
    engine = AlertEngine(re_alert_cooldown_seconds=300)

    # First poll
    inc1 = engine.create_incident(
        table="bank_accounts",
        record_id="ACC1023",
        expected_state={"balance": "1000.0000"},
        current_state={"balance": "9999.0000"}
    )
    assert inc1["deduplicated"] is False
    assert inc1["occurrence_count"] == 1
    inc1_id = inc1["incident_id"]

    # Second poll immediately after (same discrepancy)
    inc2 = engine.create_incident(
        table="bank_accounts",
        record_id="ACC1023",
        expected_state={"balance": "1000.0000"},
        current_state={"balance": "9999.0000"}
    )
    assert inc2["deduplicated"] is True
    assert inc2["incident_id"] == inc1_id # Same incident preserved
    assert inc2["occurrence_count"] == 2
    assert "disclaimer" in inc2

    # Verify total incidents in engine is still 1
    all_incs = engine.get_all_incidents()
    assert len(all_incs) == 1
    assert all_incs[0]["occurrence_count"] == 2

def test_alert_engine_creates_new_incident_on_material_discrepancy_change():
    """Verifies that when the balance materially changes, a new incident is created."""
    engine = AlertEngine()

    inc1 = engine.create_incident(
        table="bank_accounts",
        record_id="ACC1023",
        expected_state={"balance": "1000.0000"},
        current_state={"balance": "9999.0000"}
    )
    # Balance shifts again from 9999.00 to 12500.00
    inc2 = engine.create_incident(
        table="bank_accounts",
        record_id="ACC1023",
        expected_state={"balance": "1000.0000"},
        current_state={"balance": "12500.0000"}
    )

    assert inc1["incident_id"] != inc2["incident_id"]
    assert inc2["deduplicated"] is False
    assert len(engine.get_all_incidents()) == 2

def test_alert_engine_re_alert_cooldown_policy():
    """Verifies that when the cooldown period elapses, a re-alert is triggered on the existing incident."""
    engine = AlertEngine(re_alert_cooldown_seconds=1) # 1 second cooldown for testing

    inc1 = engine.create_incident(
        table="bank_accounts",
        record_id="ACC1023",
        expected_state={"balance": "500.0000"},
        current_state={"balance": "1000.0000"}
    )
    assert inc1["re_alerted"] is False

    # Wait for cooldown to elapse
    time.sleep(1.1)

    inc2 = engine.create_incident(
        table="bank_accounts",
        record_id="ACC1023",
        expected_state={"balance": "500.0000"},
        current_state={"balance": "1000.0000"}
    )
    assert inc2["incident_id"] == inc1["incident_id"]
    assert inc2["re_alerted"] is True
    assert inc2["re_alert_count"] == 1
    assert inc2["occurrence_count"] == 2

def test_database_monitor_client_deduplication():
    """Verifies that DatabaseMonitor suppresses polling alerts locally when discrepancy hasn't changed."""
    monitor = DatabaseMonitor(alert_cooldown_seconds=300)

    # Mock DB returning an account with a mismatch
    with patch("psycopg2.connect") as mock_conn_fn, \
         patch("requests.post") as mock_post:

        mock_conn = MagicMock()
        mock_cur = MagicMock()
        mock_conn_fn.return_value = mock_conn
        mock_conn.cursor.return_value.__enter__.return_value = mock_cur

        # Bank accounts query returns 1 account
        mock_cur.fetchall.return_value = [
            {"account_id": "ACC1023", "balance": Decimal("5000.0000"), "status": "ACTIVE"}
        ]
        # Audit log query returns latest expected balance of 1000.0000
        mock_cur.fetchone.return_value = {
            "new_value": {"balance": "1000.0000"},
            "timestamp": "2026-10-24T10:00:00Z"
        }
        mock_post.return_value.status_code = 201
        mock_post.return_value.json.return_value = {"incident_id": "INC-TEST-01"}

        # Scan 1: Discrepancy detected -> Post to System A
        res1 = monitor.run_single_scan()
        assert len(res1) == 1
        assert res1[0]["record_id"] == "ACC1023"
        assert mock_post.call_count == 1

        # Scan 2 immediately after: Same discrepancy -> Client suppresses post to System A
        res2 = monitor.run_single_scan()
        assert len(res2) == 1
        assert mock_post.call_count == 1 # Still 1! Suppressed!

def test_concurrent_incident_registration_deduplication():
    """
    Verifies that multiple concurrent threads attempting to register the same
    discrepancy simultaneously deduplicate cleanly without data corruption or duplicate incident rows.
    """
    import concurrent.futures
    engine = AlertEngine(re_alert_cooldown_seconds=300)

    def worker():
        return engine.create_incident(
            table="bank_accounts",
            record_id="ACC1023",
            expected_state={"balance": "1000.0000"},
            current_state={"balance": "9999.0000"}
        )

    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
        futures = [executor.submit(worker) for _ in range(10)]
        results = [f.result() for f in futures]

    incident_ids = set(r["incident_id"] for r in results)
    assert len(incident_ids) == 1  # Exactly 1 distinct incident created!
    all_incs = engine.get_all_incidents()
    assert len(all_incs) == 1
    assert all_incs[0]["occurrence_count"] == 10

def test_distinct_records_never_suppress_each_other():
    """Verifies that discrepancies on separate records never suppress or overwrite each other."""
    engine = AlertEngine()
    inc_a = engine.create_incident("bank_accounts", "ACC_A", {"balance": "100.0000"}, {"balance": "200.0000"})
    inc_b = engine.create_incident("bank_accounts", "ACC_B", {"balance": "100.0000"}, {"balance": "200.0000"})

    assert inc_a["incident_id"] != inc_b["incident_id"]
    assert len(engine.get_all_incidents()) == 2

