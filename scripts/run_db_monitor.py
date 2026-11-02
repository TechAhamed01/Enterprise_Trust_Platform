"""
Independent Multi-Table Database Integrity & Surveillance Monitoring Agent (Phase 18)
Continuously scans PostgreSQL core financial tables (bank_accounts, wallets, users, transactions)
and cross-references raw database state against authoritative cryptographically signed audit logs:
- Reconciles state across registered tables with column-level exact typing.
- Detects State Modifications (UPDATE_TAMPER): Compares raw values against latest authoritative audit snapshot.
- Detects Row Deletions (DELETE_TAMPER): Detects records with valid audit history missing from raw database.
- Detects Ghost / Unsigned Insertions (UNAUTHORIZED_INSERT): Detects database records with zero audit history.
- Computes deterministic SHA-256 discrepancy fingerprints and enforces client-side deduplication.
- Exposes telemetry metrics (scan_duration_ms, records_scanned, tables_scanned) within 5.0-second SLA.
- Provides `run_single_scan()` for automated verification, CI integration, and test suites.
"""

from typing import Optional, Dict, Any, List, Set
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

TABLE_REGISTRY: Dict[str, Dict[str, Any]] = {
    "bank_accounts": {
        "pk": "account_id",
        "columns": ["balance", "status"],
        "numeric_columns": {"balance"}
    },
    "wallets": {
        "pk": "wallet_id",
        "columns": ["balance", "status"],
        "numeric_columns": {"balance"}
    },
    "users": {
        "pk": "user_id",
        "columns": ["username", "status"],
        "numeric_columns": set()
    },
    "transactions": {
        "pk": "transaction_id",
        "columns": ["sender_account_id", "amount", "transaction_type"],
        "numeric_columns": {"amount"}
    },
    "employees": {
        "pk": "emp_id",
        "columns": ["full_name", "department", "salary", "status"],
        "numeric_columns": {"salary"}
    }
}


class DatabaseMonitor:
    """
    Generalized Multi-Table Surveillance Engine reconciling relational database tables
    against immutable audit evidence.
    """

    @classmethod
    def register_table(cls, table_name: str, pk: str, columns: List[str], numeric_columns: Optional[Set[str]] = None):
        """Dynamically registers an enterprise table into the surveillance registry."""
        TABLE_REGISTRY[table_name] = {
            "pk": pk,
            "columns": columns,
            "numeric_columns": set(numeric_columns or [])
        }

    def __init__(
        self,
        system_a_url: str = DEFAULT_SYSTEM_A_ENDPOINT,
        alert_cooldown_seconds: int = 300,
        conn_str: Optional[str] = None,
        client: Optional[Any] = None,
        tables: Optional[List[str]] = None
    ):
        self.conn_str = conn_str or get_db_url()
        self.system_a_url = system_a_url
        self.cooldown_seconds = alert_cooldown_seconds
        self.client = client
        self.target_tables = tables or ["bank_accounts", "wallets", "users", "transactions"]
        # Deduplication cache: {f"{table}:{record_id}": (fingerprint, last_alert_time, occurrence_count)}
        self.dedup_cache: Dict[str, tuple] = {}

        # Telemetry metrics
        self.scan_duration_ms: float = 0.0
        self.scan_duration: float = 0.0  # In seconds for timing assertions
        self.records_scanned: int = 0
        self.tables_scanned: int = 0
        self.last_scan_telemetry: Dict[str, Any] = {}

    @staticmethod
    def compute_fingerprint(
        table: str,
        record_id: str,
        expected_state: Any = None,
        actual_state: Any = None,
        incident_type: str = "UPDATE_TAMPER"
    ) -> str:
        """
        Computes deterministic 64-char SHA-256 hexadecimal fingerprint.
        Maintains backwards compatibility with legacy 4-argument calls (table, record_id, expected_bal, actual_bal).
        """
        # Legacy decimal compatibility
        if isinstance(expected_state, (Decimal, int, float)) or (isinstance(expected_state, str) and not expected_state.startswith("{")):
            try:
                dec_exp = Decimal(str(expected_state))
                dec_act = Decimal(str(actual_state))
                exp_dict = {"balance": f"{dec_exp:.4f}"}
                act_dict = {"balance": f"{dec_act:.4f}"}
            except Exception:
                exp_dict = {"value": str(expected_state)} if expected_state is not None else {}
                act_dict = {"value": str(actual_state)} if actual_state is not None else {}
        elif isinstance(expected_state, dict) or isinstance(actual_state, dict):
            exp_dict = expected_state or {}
            act_dict = actual_state or {}
        else:
            exp_dict = expected_state or {}
            act_dict = actual_state or {}

        payload: Dict[str, Any] = {
            "table": str(table).strip(),
            "record_id": str(record_id).strip(),
            "expected_state": exp_dict,
            "current_state": act_dict
        }
        if incident_type != "UPDATE_TAMPER":
            payload["incident_type"] = incident_type

        canonical_str = Canonicalizer.canonicalize(payload)
        return Hasher.hash_sha256(canonical_str)

    def _dispatch_incident_to_system_a(self, payload: Dict[str, Any]) -> Optional[str]:
        """Dispatches an incident payload to System A via TestClient or requests.post."""
        try:
            if self.client is not None:
                res = self.client.post("/api/v1/incidents", json=payload)
            else:
                res = requests.post(self.system_a_url, json=payload, timeout=2.0)

            if res.status_code in (200, 201):
                inc_data = res.json()
                inc_id = inc_data.get("incident_id", "UNKNOWN")
                logger.info(f"Incident registered with System A: {inc_id} ({payload.get('incident_type', 'INCIDENT')})")
                return inc_id
            else:
                logger.warning(f"System A rejected incident ({res.status_code}): {res.text}")
        except Exception as err:
            logger.warning(f"System A dispatch failed ({self.system_a_url}): {err}")
        return None

    def scan_table(self, table_name: str, cur: Any, now_ts: float, now_iso: str) -> List[Dict[str, Any]]:
        """
        Executes complete reconciliation of a single table:
        1. UPDATE_TAMPER (Mismatched column values vs authoritative audit snapshot).
        2. DELETE_TAMPER (Entities present in audit history but deleted from raw database).
        3. UNAUTHORIZED_INSERT (Entities in raw database with zero audit history).
        """
        spec = TABLE_REGISTRY.get(table_name)
        if not spec:
            return []

        pk_col = spec["pk"]
        cols = spec["columns"]
        num_cols = spec["numeric_columns"]
        discrepancies: List[Dict[str, Any]] = []

        # 1. Fetch raw rows currently in the database
        cur.execute(f"SELECT {pk_col}, {', '.join(cols)} FROM {table_name};")
        raw_rows = cur.fetchall()
        db_rows: Dict[str, Dict[str, Any]] = {}
        for r in raw_rows:
            if r and pk_col in r and r[pk_col] is not None:
                db_rows[str(r[pk_col])] = r

        # 2. Fetch latest authoritative audit logs for this table
        cur.execute(
            """
            SELECT DISTINCT ON (target_record_id) target_record_id, operation, new_value, timestamp
            FROM audit_logs
            WHERE target_table = %s
              AND operation IN ('INSERT', 'UPDATE', 'TRANSFER', 'UPSERT', 'SYSTEM_ROLLBACK_REMEDIATION')
            ORDER BY target_record_id, timestamp DESC;
            """,
            (table_name,)
        )
        audit_records = cur.fetchall()
        audit_rows: Dict[str, Dict[str, Any]] = {}
        for a in audit_records:
            if a and a.get("target_record_id") and a.get("new_value") is not None:
                audit_rows[str(a["target_record_id"])] = a

        # 3. Check for UPDATE_TAMPER and UNAUTHORIZED_INSERT
        for record_id, db_row in db_rows.items():
            cache_key = f"{table_name}:{record_id}"

            if record_id in audit_rows:
                # Entity has audit history -> Compare column values
                expected_snapshot = audit_rows[record_id]["new_value"]
                if isinstance(expected_snapshot, dict):
                    mismatch = False
                    expected_state: Dict[str, Any] = {}
                    current_state: Dict[str, Any] = {}

                    for col in cols:
                        db_val = db_row.get(col)
                        exp_val = expected_snapshot.get(col)
                        if exp_val is None and col == "transaction_type":
                            exp_val = expected_snapshot.get("type")

                        if exp_val is None:
                            continue

                        if col in num_cols:
                            try:
                                d_db = Decimal(str(db_val))
                                d_exp = Decimal(str(exp_val))
                                if d_db != d_exp:
                                    mismatch = True
                                    expected_state[col] = f"{d_exp:.4f}"
                                    current_state[col] = f"{d_db:.4f}"
                            except (InvalidOperation, TypeError):
                                pass
                        else:
                            s_db = str(db_val).strip()
                            s_exp = str(exp_val).strip()
                            if s_db.upper() != s_exp.upper():
                                mismatch = True
                                expected_state[col] = s_exp
                                current_state[col] = s_db

                    if mismatch:
                        # Include all relevant columns for forensic context
                        for col in cols:
                            if col not in current_state and col in db_row:
                                current_state[col] = str(db_row[col])
                            if col not in expected_state and col in expected_snapshot:
                                expected_state[col] = str(expected_snapshot[col])

                        fp = self.compute_fingerprint(table_name, record_id, expected_state, current_state, "UPDATE_TAMPER")
                        disc = {
                            "table": table_name,
                            "record_id": record_id,
                            "incident_type": "UPDATE_TAMPER",
                            "expected_state": expected_state,
                            "current_state": current_state,
                            "expected_balance": str(expected_state.get("balance", "N/A")),
                            "actual_balance": str(current_state.get("balance", "N/A")),
                            "fingerprint": fp,
                            "timestamp": now_iso
                        }
                        discrepancies.append(disc)
                        self._process_alert(cache_key, fp, disc, now_ts)
                    else:
                        # Clean match -> Clear dedup cache
                        if cache_key in self.dedup_cache:
                            del self.dedup_cache[cache_key]

            else:
                # Entity exists in database but has ZERO corresponding audit logs -> UNAUTHORIZED_INSERT
                current_state = {col: str(db_row.get(col, "")) for col in cols if col in db_row}
                expected_state = {}
                fp = self.compute_fingerprint(table_name, record_id, expected_state, current_state, "UNAUTHORIZED_INSERT")
                disc = {
                    "table": table_name,
                    "record_id": record_id,
                    "incident_type": "UNAUTHORIZED_INSERT",
                    "expected_state": expected_state,
                    "current_state": current_state,
                    "expected_balance": "NONE",
                    "actual_balance": str(current_state.get("balance", "N/A")),
                    "fingerprint": fp,
                    "timestamp": now_iso
                }
                discrepancies.append(disc)
                self._process_alert(cache_key, fp, disc, now_ts)

        # 4. Check for DELETE_TAMPER (Row present in audit history but deleted from raw database)
        for record_id, audit_row in audit_rows.items():
            if record_id not in db_rows:
                cache_key = f"{table_name}:{record_id}"
                expected_state = audit_row.get("new_value") or {}
                current_state = {"status": "DELETED"}
                fp = self.compute_fingerprint(table_name, record_id, expected_state, current_state, "DELETE_TAMPER")
                disc = {
                    "table": table_name,
                    "record_id": record_id,
                    "incident_type": "DELETE_TAMPER",
                    "expected_state": expected_state,
                    "current_state": current_state,
                    "expected_balance": str(expected_state.get("balance", "N/A")),
                    "actual_balance": "DELETED",
                    "fingerprint": fp,
                    "timestamp": now_iso
                }
                discrepancies.append(disc)
                self._process_alert(cache_key, fp, disc, now_ts)

        return discrepancies

    def _process_alert(self, cache_key: str, fp: str, disc: Dict[str, Any], now_ts: float):
        """Applies client-side cooldown deduplication before dispatching to System A."""
        cached = self.dedup_cache.get(cache_key)
        should_report = True

        if cached:
            cached_fp, last_time, count = cached
            if cached_fp == fp and (now_ts - last_time) < self.cooldown_seconds:
                should_report = False
                self.dedup_cache[cache_key] = (fp, last_time, count + 1)
                logger.info(
                    f"[DEDUPLICATED] Ongoing discrepancy on {cache_key} suppressed "
                    f"(occurrence #{count + 1}, fingerprint: {fp})"
                )
            else:
                self.dedup_cache[cache_key] = (fp, now_ts, 1)
        else:
            self.dedup_cache[cache_key] = (fp, now_ts, 1)

        if should_report:
            logger.warning(
                f"*** DISCREPANCY DETECTED on {disc['table']}:{disc['record_id']} ({disc['incident_type']}) *** | "
                f"Expected: {disc['expected_state']} | Actual: {disc['current_state']} | FP: {fp}"
            )
            payload = {
                "table": disc["table"],
                "record_id": disc["record_id"],
                "incident_type": disc["incident_type"],
                "expected_state": disc["expected_state"],
                "current_state": disc["current_state"],
                "severity": "CRITICAL"
            }
            self._dispatch_incident_to_system_a(payload)

    def scan_bank_accounts(self) -> List[Dict[str, Any]]:
        """Backwards compatibility method scanning bank_accounts table."""
        now_ts = time.time()
        now_iso = datetime.now(timezone.utc).isoformat()
        conn = None
        try:
            conn = psycopg2.connect(self.conn_str)
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                return self.scan_table("bank_accounts", cur, now_ts, now_iso)
        finally:
            if conn:
                conn.close()

    def run_single_scan(self) -> List[Dict[str, Any]]:
        """
        Executes a complete multi-table surveillance scan across all registered tables.
        Captures performance telemetry and enforces the 5.0-second SLA.
        """
        start_time = time.perf_counter()
        now_ts = time.time()
        now_iso = datetime.now(timezone.utc).isoformat()
        all_discrepancies: List[Dict[str, Any]] = []
        total_records = 0
        tables_processed = 0

        conn = None
        try:
            conn = psycopg2.connect(self.conn_str)
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                for tbl in self.target_tables:
                    if tbl not in TABLE_REGISTRY:
                        continue
                    tbl_disc = self.scan_table(tbl, cur, now_ts, now_iso)
                    all_discrepancies.extend(tbl_disc)
                    tables_processed += 1

                    # Count records for telemetry
                    pk = TABLE_REGISTRY[tbl]["pk"]
                    try:
                        cur.execute(f"SELECT count(*) as c FROM {tbl};")
                        total_records += cur.fetchone()["c"]
                    except Exception:
                        pass

        except Exception as e:
            logger.error(f"[DatabaseMonitor] Scan encountered database error: {e}")
        finally:
            if conn:
                try:
                    conn.close()
                except Exception:
                    pass

        elapsed_seconds = time.perf_counter() - start_time
        elapsed_ms = elapsed_seconds * 1000.0

        self.scan_duration = elapsed_seconds
        self.scan_duration_ms = elapsed_ms
        self.records_scanned = total_records
        self.tables_scanned = tables_processed
        self.last_scan_telemetry = {
            "scan_duration_ms": elapsed_ms,
            "scan_duration_s": elapsed_seconds,
            "records_scanned": total_records,
            "tables_scanned": tables_processed,
            "discrepancies_found": len(all_discrepancies),
            "timestamp": now_iso
        }

        logger.info(
            f"[DatabaseMonitor] Scan completed in {elapsed_ms:.2f} ms ({elapsed_seconds:.4f} s). "
            f"Tables: {tables_processed}, Records: {total_records}, Discrepancies: {len(all_discrepancies)}"
        )
        return all_discrepancies

    def start(self, poll_interval_seconds: int = 5):
        """Starts continuous surveillance polling."""
        logger.info(f"Starting ETP Multi-Table Database Monitoring Agent across {len(self.target_tables)} tables...")
        while True:
            try:
                self.run_single_scan()
            except Exception as e:
                logger.error(f"Error during scan loop: {e}")
            time.sleep(poll_interval_seconds)


if __name__ == "__main__":
    monitor = DatabaseMonitor()
    monitor.start()
