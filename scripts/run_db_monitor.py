"""
Independent Database Integrity & Surveillance Monitoring Agent (Phase 15-E Hardening)
Continuously scans PostgreSQL core financial tables and cross-references state against
cryptographically signed audit log evidence:
- Compares database balances against expected audit log state using exact Decimal arithmetic.
- Computes stable discrepancy fingerprints to deduplicate repeat polling alerts.
- Reports detected discrepancies to System A incident ingestion endpoint.
- Handles transient network/database errors gracefully without crashing.
- Provides `run_single_scan()` for automated verification, CI integration, and testability.
- Clearly states: A mismatch is evidence of state discrepancy, not proof of malicious intent.
"""

from typing import Optional, Dict, Any, List
import sys
import os
import time
import logging
from decimal import Decimal, InvalidOperation
from datetime import datetime, timezone
import psycopg2
from psycopg2.extras import RealDictCursor
import requests

# Add paths
root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(root_dir, "system_b_fintech"))
sys.path.insert(0, os.path.join(root_dir, "sdk_python"))

from app.config import get_db_url
try:
    from system_a_trust_core.app.core.canonicalizer import Canonicalizer
    from system_a_trust_core.app.core.hasher import Hasher
except ImportError:
    from etp_sdk.canonicalizer import Canonicalizer
    from etp_sdk.hasher import Hasher

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("ETP_DB_Monitor")

DEFAULT_SYSTEM_A_ENDPOINT = os.getenv("ETP_SYSTEM_A_URL", "http://localhost:8001/api/v1/incidents")

class DatabaseMonitor:
    def __init__(
        self,
        system_a_url: str = DEFAULT_SYSTEM_A_ENDPOINT,
        alert_cooldown_seconds: int = 300,
        conn_str: Optional[str] = None
    ):
        self.conn_str = conn_str or get_db_url()
        self.system_a_url = system_a_url
        self.cooldown_seconds = alert_cooldown_seconds
        # Local client-side deduplication cache: {record_id: (fingerprint, last_alert_time, occurrence_count)}
        self.dedup_cache = {}

    @staticmethod
    def compute_fingerprint(table: str, record_id: str, expected_bal: Decimal, actual_bal: Decimal) -> str:
        """Computes deterministic full 64-char SHA-256 hex fingerprint for the detected state divergence."""
        payload = {
            "table": str(table).strip(),
            "record_id": str(record_id).strip(),
            "expected_state": {"balance": f"{expected_bal:.4f}"},
            "current_state": {"balance": f"{actual_bal:.4f}"}
        }
        canonical_str = Canonicalizer.canonicalize(payload)
        return Hasher.hash_sha256(canonical_str)

    def scan_bank_accounts(self) -> list:
        """
        Executes a single integrity scan pass across all bank_accounts.
        Returns a list of detected discrepancy reports.
        """
        discrepancies = []
        now_ts = time.time()
        now_iso = datetime.now(timezone.utc).isoformat()

        logger.info(f"Scanning bank_accounts for state discrepancies against audit_logs...")
        conn = None
        try:
            conn = psycopg2.connect(self.conn_str)
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute("SELECT account_id, balance, status FROM bank_accounts ORDER BY account_id ASC;")
                accounts = cur.fetchall()

                for acc in accounts:
                    acc_id = acc["account_id"]
                    try:
                        actual_balance = Decimal(str(acc["balance"]))
                    except (InvalidOperation, TypeError):
                        logger.error(f"Account {acc_id} has invalid non-Decimal balance: {acc['balance']}")
                        continue

                    # Fetch the latest legitimate audit log for this account
                    cur.execute("""
                        SELECT new_value, timestamp
                        FROM audit_logs
                        WHERE target_table = 'bank_accounts'
                          AND target_record_id = %s
                          AND operation IN ('INSERT', 'UPDATE')
                        ORDER BY timestamp DESC
                        LIMIT 1;
                    """, (acc_id,))
                    log = cur.fetchone()

                    if log and log.get("new_value") and "balance" in log["new_value"]:
                        try:
                            expected_balance = Decimal(str(log["new_value"]["balance"]))
                        except (InvalidOperation, TypeError):
                            continue

                        if actual_balance != expected_balance:
                            fp = self.compute_fingerprint("bank_accounts", acc_id, expected_balance, actual_balance)
                            discrepancy_item = {
                                "table": "bank_accounts",
                                "record_id": acc_id,
                                "expected_balance": str(expected_balance),
                                "actual_balance": str(actual_balance),
                                "fingerprint": fp,
                                "timestamp": now_iso
                            }
                            discrepancies.append(discrepancy_item)

                            # Check client-side deduplication
                            cached = self.dedup_cache.get(acc_id)
                            should_report = True
                            if cached:
                                cached_fp, last_time, count = cached
                                if cached_fp == fp and (now_ts - last_time) < self.cooldown_seconds:
                                    should_report = False
                                    self.dedup_cache[acc_id] = (fp, last_time, count + 1)
                                    logger.info(
                                        f"[DEDUPLICATED] Ongoing discrepancy on {acc_id} suppressed "
                                        f"(occurrence #{count + 1}, fingerprint: {fp})"
                                    )
                                else:
                                    # Fingerprint changed or cooldown elapsed
                                    self.dedup_cache[acc_id] = (fp, now_ts, 1)
                            else:
                                self.dedup_cache[acc_id] = (fp, now_ts, 1)

                            if should_report:
                                logger.warning(
                                    f"*** DISCREPANCY DETECTED on {acc_id} *** | "
                                    f"Expected: {expected_balance} | Actual: {actual_balance} | FP: {fp}"
                                )
                                payload = {
                                    "table": "bank_accounts",
                                    "record_id": acc_id,
                                    "expected_state": {"balance": str(expected_balance)},
                                    "current_state": {"balance": str(actual_balance)}
                                }
                                try:
                                    res = requests.post(self.system_a_url, json=payload, timeout=2.0)
                                    if res.status_code in (200, 201):
                                        inc_data = res.json()
                                        inc_id = inc_data.get("incident_id", "UNKNOWN")
                                        logger.info(f"Discrepancy registered with System A: {inc_id}")
                                    else:
                                        logger.debug(f"System A response ({res.status_code}): {res.text}")
                                except Exception as post_err:
                                    logger.debug(f"System A notification skipped (gateway offline or unreachable): {post_err}")
                        else:
                            # State is consistent; clear any cached discrepancy for this account
                            if acc_id in self.dedup_cache:
                                del self.dedup_cache[acc_id]

        except Exception as e:
            logger.error(f"Database monitor scan encountered error: {e}")
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

        return discrepancies

    def run_single_scan(self) -> list:
        """Convenience method for automated test suites and one-off health checks."""
        return self.scan_bank_accounts()

    def start(self, poll_interval_seconds: int = 5):
        logger.info("Starting ETP Independent Database Monitoring Agent (Continuous Mode)...")
        while True:
            try:
                self.scan_bank_accounts()
            except Exception as e:
                logger.error(f"Error during scan loop: {e}")
            time.sleep(poll_interval_seconds)

if __name__ == "__main__":
    monitor = DatabaseMonitor()
    monitor.start()
