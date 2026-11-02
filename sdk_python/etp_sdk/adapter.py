"""
Enterprise Trust Platform (ETP) - Approach A: Database Connection Proxy
Transparently wraps standard Python DB-API 2.0 database connections (e.g., psycopg2).
Intercepts mutating SQL queries (INSERT, UPDATE, DELETE) to:
1. Capture before-and-after state snapshots.
2. Record atomic audit entries in `audit_logs` within the caller's active transaction.
3. Canonicalize state transitions using RFC 8785 deterministic ordering.
4. Generate SHA-256 digests and SECP256k1 digital signatures.
5. Dispatch cryptographic trust proofs to System A with durable local outbox fallback.
"""

import os
import re
import json
import uuid
import time
import socket
import logging
from datetime import datetime, timezone, date
from decimal import Decimal
from typing import Any, Dict, List, Optional, Tuple, Set

from .canonicalizer import Canonicalizer
from .hasher import Hasher
from .crypto_signer import CryptoSigner
from .client import SystemAClient

logger = logging.getLogger(__name__)

DEFAULT_OUTBOX_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "../../../logs/audit_outbox.jsonl")
)


def _serialize_for_json(obj: Any) -> Any:
    """Recursively serializes Decimals, UUIDs, datetimes, and complex types for JSON encoding."""
    if isinstance(obj, dict):
        return {k: _serialize_for_json(v) for k, v in obj.items()}
    elif isinstance(obj, (list, tuple)):
        return [_serialize_for_json(v) for v in obj]
    elif isinstance(obj, Decimal):
        return f"{float(obj):.4f}" if obj.as_tuple().exponent < -2 else str(obj)
    elif isinstance(obj, (datetime, date)):
        return obj.isoformat()
    elif isinstance(obj, uuid.UUID):
        return str(obj)
    return obj


class ETPCursorProxy:
    """
    Transparent PEP 249 Cursor Proxy.
    Intercepts execution of mutating queries to extract before/after states,
    commit atomic audit logs, and dispatch signed cryptographic proofs.
    """

    def __init__(self, raw_cursor: Any, proxy_conn: "ETPDatabaseProxy"):
        self.raw_cursor = raw_cursor
        self.proxy_conn = proxy_conn
        self._pk_cache: Dict[str, str] = {}

    def __getattr__(self, name: str) -> Any:
        return getattr(self.raw_cursor, name)

    def __enter__(self) -> "ETPCursorProxy":
        self.raw_cursor.__enter__()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> Any:
        return self.raw_cursor.__exit__(exc_type, exc_val, exc_tb)

    def __iter__(self):
        return iter(self.raw_cursor)

    def __next__(self):
        return next(self.raw_cursor)

    def _get_operation(self, query_str: str) -> Optional[str]:
        """Identifies SQL operation type from raw statement."""
        # Strip comments and whitespace
        clean = re.sub(r'--.*?\n|/\*.*?\*/', '', query_str, flags=re.DOTALL).strip()
        if not clean:
            return None
        first_token = clean.split()[0].upper()
        if first_token in ("INSERT", "UPDATE", "DELETE"):
            return first_token
        return None

    def _extract_table_name(self, query_str: str, op: str) -> Optional[str]:
        """Extracts the target table name from an INSERT, UPDATE, or DELETE statement."""
        clean = re.sub(r'--.*?\n|/\*.*?\*/', '', query_str, flags=re.DOTALL).strip()
        if op == "INSERT":
            m = re.search(r'\bINSERT\s+INTO\s+([^\s\(\)]+)', clean, re.IGNORECASE)
            if not m:
                m = re.search(r'\bINSERT\s+([^\s\(\)]+)', clean, re.IGNORECASE)
        elif op == "UPDATE":
            m = re.search(r'\bUPDATE\s+([^\s\(\)]+)', clean, re.IGNORECASE)
        elif op == "DELETE":
            m = re.search(r'\bDELETE\s+FROM\s+([^\s\(\)]+)', clean, re.IGNORECASE)
            if not m:
                m = re.search(r'\bDELETE\s+([^\s\(\)]+)', clean, re.IGNORECASE)
        else:
            return None

        if m:
            raw_tbl = m.group(1).strip().strip('"\'`')
            # Strip schema prefix if present (e.g. public.employees -> employees)
            return raw_tbl.split('.')[-1]
        return None

    def _get_primary_key_column(self, table: str) -> str:
        """Determines the primary key column name for a given table, using cache or DB query."""
        if table in self._pk_cache:
            return self._pk_cache[table]

        # Common defaults
        known_pks = {
            "employees": "emp_id",
            "bank_accounts": "account_id",
            "wallets": "wallet_id",
            "users": "user_id",
            "transactions": "transaction_id",
            "audit_logs": "log_id"
        }
        if table in known_pks:
            self._pk_cache[table] = known_pks[table]
            return known_pks[table]

        try:
            with self.proxy_conn.raw_connection.cursor() as cur:
                cur.execute(
                    """
                    SELECT a.attname
                    FROM   pg_index i
                    JOIN   pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = ANY(i.indkey)
                    WHERE  i.indrelid = %s::regclass
                    AND    i.indisprimary;
                    """,
                    (table,)
                )
                row = cur.fetchone()
                if row:
                    pk = row[0]
                    self._pk_cache[table] = pk
                    return pk
        except Exception:
            pass

        fallback = "id"
        self._pk_cache[table] = fallback
        return fallback

    def _capture_before_state(self, table: str, query_str: str, params: Any) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Queries the before-state snapshot of records targeted by an UPDATE or DELETE."""
        where_match = re.search(r'\bWHERE\b\s+(.*)$', query_str, re.IGNORECASE | re.DOTALL)
        if not where_match:
            return None, None

        where_clause = where_match.group(1).strip().rstrip(';')
        pk_col = self._get_primary_key_column(table)

        try:
            with self.proxy_conn.raw_connection.cursor() as cur:
                select_sql = f"SELECT * FROM {table} WHERE {where_clause}"
                # If params were used in WHERE clause
                if params is not None and ('%s' in where_clause or '?' in where_clause):
                    # Count placeholders in WHERE clause vs total query
                    cur.execute(select_sql, params)
                else:
                    cur.execute(select_sql)

                rows = cur.fetchall()
                if rows and cur.description:
                    col_names = [d[0] for d in cur.description]
                    # Capture first matched record
                    rec_dict = dict(zip(col_names, rows[0]))
                    rec_id = str(rec_dict.get(pk_col, ""))
                    return _serialize_for_json(rec_dict), rec_id
        except Exception as e:
            logger.debug(f"[ETPCursorProxy] Before-state capture notice: {e}")
            return None, None

        return None, None

    def _capture_after_state(
        self,
        table: str,
        query_str: str,
        params: Any,
        before_state: Optional[Dict[str, Any]],
        known_record_id: Optional[str]
    ) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
        """Queries the after-state snapshot of records modified by an INSERT or UPDATE."""
        pk_col = self._get_primary_key_column(table)
        rec_id = known_record_id

        # If INSERT, attempt to extract record ID from params or literal SQL
        if not rec_id:
            # Check params first
            if params:
                if isinstance(params, (list, tuple)) and len(params) > 0:
                    rec_id = str(params[0])
                elif isinstance(params, dict) and pk_col in params:
                    rec_id = str(params[pk_col])

            # Check VALUES regex
            if not rec_id:
                val_match = re.search(r'\bVALUES\s*\(\s*[\'"]?([^\'",\s\)]+)', query_str, re.IGNORECASE)
                if val_match:
                    rec_id = val_match.group(1).strip()

        if not rec_id:
            return None, None

        try:
            with self.proxy_conn.raw_connection.cursor() as cur:
                cur.execute(f"SELECT * FROM {table} WHERE {pk_col} = %s;", (rec_id,))
                row = cur.fetchone()
                if row and cur.description:
                    col_names = [d[0] for d in cur.description]
                    rec_dict = dict(zip(col_names, row))
                    return _serialize_for_json(rec_dict), str(rec_dict.get(pk_col, rec_id))
        except Exception as e:
            logger.debug(f"[ETPCursorProxy] After-state capture notice: {e}")
            return None, rec_id

        return None, rec_id

    def _record_audit_log(
        self,
        operation: str,
        table: str,
        record_id: str,
        before_state: Optional[Dict[str, Any]],
        after_state: Optional[Dict[str, Any]]
    ) -> str:
        """Appends an immutable audit record to `audit_logs` in the active caller transaction."""
        log_id = str(uuid.uuid4())
        session_id = self.proxy_conn.session_id or self.proxy_conn.app_id
        valid_user_id = None
        if self.proxy_conn.user_id:
            try:
                valid_user_id = str(uuid.UUID(str(self.proxy_conn.user_id)))
            except (ValueError, TypeError, AttributeError):
                valid_user_id = None

        old_val_json = json.dumps(before_state) if before_state is not None else None
        new_val_json = json.dumps(after_state) if after_state is not None else None

        with self.proxy_conn.raw_connection.cursor() as cur:
            cur.execute(
                """
                INSERT INTO audit_logs (
                    log_id, session_id, user_id, operation, target_table, target_record_id,
                    old_value, new_value, ip_address, timestamp
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, '127.0.0.1', NOW());
                """,
                (
                    log_id,
                    session_id,
                    valid_user_id,
                    operation,
                    table,
                    str(record_id),
                    old_val_json,
                    new_val_json
                )
            )
        return log_id

    def _dispatch_proof(
        self,
        log_id: str,
        operation: str,
        table: str,
        record_id: str,
        before_state: Optional[Dict[str, Any]],
        after_state: Optional[Dict[str, Any]]
    ):
        """Constructs RFC 8785 canonical digest, signs with SECP256k1, and dispatches to System A."""
        proof_payload = {
            "log_id": log_id,
            "session_id": self.proxy_conn.session_id or self.proxy_conn.app_id,
            "operation": operation,
            "target_table": table,
            "target_record_id": str(record_id),
            "old_value": before_state,
            "new_value": after_state
        }

        try:
            canonical_str = Canonicalizer.canonicalize(proof_payload)
            digest_hex = Hasher.hash_sha256(canonical_str)
            signature_hex = CryptoSigner.sign_digest(self.proxy_conn.private_key_obj, digest_hex)

            tx_id = f"PROOF-{log_id[:8].upper()}"
            proof_data = {
                "transaction_id": tx_id,
                "hash": digest_hex,
                "signature": signature_hex,
                "table": table,
                "public_key": self.proxy_conn.public_key_pem
            }

            # 1. In-process TestClient dispatch (if running under automated tests)
            if self.proxy_conn.test_client is not None:
                res = self.proxy_conn.test_client.post("/api/v1/trust/proof", json=proof_data)
                if res.status_code in (200, 201):
                    logger.info(f"[ETPCursorProxy] Proof {tx_id} committed to System A via TestClient.")
                    return
                else:
                    logger.warning(f"[ETPCursorProxy] TestClient returned status {res.status_code}")

            # 2. HTTP Gateway dispatch
            success = self.proxy_conn.client.submit_proof(proof_data)
            if not success:
                self._spool_to_outbox(proof_payload)

        except Exception as e:
            logger.warning(f"[ETPCursorProxy] Proof dispatch notice: {e}; spooling to durable outbox.")
            self._spool_to_outbox(proof_payload)

    def _spool_to_outbox(self, event_record: Dict[str, Any]):
        """Durable outbox spooling using append and fsync()."""
        try:
            out_path = self.proxy_conn.outbox_path or DEFAULT_OUTBOX_PATH
            os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
            with open(out_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(event_record) + "\n")
                f.flush()
                try:
                    os.fsync(f.fileno())
                except (AttributeError, OSError):
                    pass
        except Exception as outbox_err:
            logger.error(f"[ETPCursorProxy] Failed to spool to outbox: {outbox_err}")

    def execute(self, query: Any, params: Any = None) -> Any:
        query_str = str(query).strip()
        if not query_str:
            return self.raw_cursor.execute(query, params) if params is not None else self.raw_cursor.execute(query)

        op = self._get_operation(query_str)
        if not op or not self.proxy_conn.enable_auto_proof:
            return self.raw_cursor.execute(query, params) if params is not None else self.raw_cursor.execute(query)

        table = self._extract_table_name(query_str, op)
        if not table or table == "audit_logs":
            return self.raw_cursor.execute(query, params) if params is not None else self.raw_cursor.execute(query)

        # 1. Before-State Snapshot
        before_state, rec_id = None, None
        if op in ("UPDATE", "DELETE"):
            before_state, rec_id = self._capture_before_state(table, query_str, params)

        # 2. Execute Caller SQL
        if params is not None:
            result = self.raw_cursor.execute(query, params)
        else:
            result = self.raw_cursor.execute(query)

        # 3. After-State Snapshot
        after_state = None
        if op in ("INSERT", "UPDATE"):
            after_state, after_id = self._capture_after_state(table, query_str, params, before_state, rec_id)
            if after_id:
                rec_id = after_id

        if not rec_id:
            rec_id = f"{table}-{uuid.uuid4().hex[:8].upper()}"

        # 4. Atomic Audit Log Persistence
        log_id = self._record_audit_log(op, table, rec_id, before_state, after_state)

        # 5. Cryptographic Proof Generation & Dispatch
        self._dispatch_proof(log_id, op, table, rec_id, before_state, after_state)

        return result

    def executemany(self, query: Any, seq_of_params: Any) -> Any:
        for p in seq_of_params:
            self.execute(query, p)


class ETPDatabaseProxy:
    """
    Plug-and-play PEP 249 Database Connection Proxy.
    Wraps standard database connections to inject transparent tamper-evident audit
    logging and cryptographic trust proofs.
    """

    def __init__(
        self,
        raw_connection: Any,
        system_a_url: str = "http://localhost:8001",
        private_key_path: Optional[str] = None,
        private_key_pem: Optional[bytes] = None,
        app_id: str = "ENTERPRISE-APP",
        session_id: Optional[str] = None,
        user_id: Optional[str] = None,
        enable_auto_proof: bool = True,
        test_client: Optional[Any] = None,
        outbox_path: Optional[str] = None
    ):
        self.raw_connection = raw_connection
        self.system_a_url = system_a_url.rstrip('/')
        self.app_id = app_id
        self.session_id = session_id
        self.user_id = user_id
        self.enable_auto_proof = enable_auto_proof
        self.test_client = test_client
        self.outbox_path = outbox_path or DEFAULT_OUTBOX_PATH

        # Initialize or load SECP256k1 keypair
        self.private_key_obj, self.public_key_pem = self._init_keys(private_key_path, private_key_pem)

        # System A REST Client
        endpoint = f"{self.system_a_url}/api/v1/trust/proof"
        self.client = SystemAClient(endpoint_url=endpoint)

    def _init_keys(self, key_path: Optional[str], key_pem: Optional[bytes]) -> Tuple[Any, str]:
        """Loads provided private key or resolves default keys."""
        if key_pem:
            priv_obj = CryptoSigner.load_private_key(key_pem)
            pub_obj = priv_obj.public_key()
            from cryptography.hazmat.primitives import serialization
            pub_pem = pub_obj.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ).decode('utf-8')
            return priv_obj, pub_pem

        if key_path and os.path.exists(key_path):
            with open(key_path, 'rb') as f:
                data = f.read()
            priv_obj = CryptoSigner.load_private_key(data)
            pub_obj = priv_obj.public_key()
            from cryptography.hazmat.primitives import serialization
            pub_pem = pub_obj.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo
            ).decode('utf-8')
            return priv_obj, pub_pem

        # Try default repository key
        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../"))
        default_priv = os.path.join(repo_root, "infra", "crypto", "keys", "system_b_private.pem")
        default_pub = os.path.join(repo_root, "infra", "crypto", "keys", "system_b_public.pem")

        if os.path.exists(default_priv) and os.path.exists(default_pub):
            priv_data, pub_data = CryptoSigner.load_key_pair_from_files(default_priv, default_pub)
            return CryptoSigner.load_private_key(priv_data), pub_data.decode('utf-8')

        # Fallback: Ephemeral keypair
        logger.info("[ETPDatabaseProxy] Generating ephemeral SECP256k1 keypair.")
        priv_bytes, pub_bytes = CryptoSigner.generate_key_pair()
        return CryptoSigner.load_private_key(priv_bytes), pub_bytes.decode('utf-8')

    def cursor(self, *args, **kwargs) -> ETPCursorProxy:
        """Returns an ETPCursorProxy wrapping the underlying cursor."""
        raw_cur = self.raw_connection.cursor(*args, **kwargs)
        return ETPCursorProxy(raw_cur, self)

    def commit(self):
        """Delegates commit directly to underlying connection."""
        return self.raw_connection.commit()

    def rollback(self):
        """Delegates rollback directly to underlying connection."""
        return self.raw_connection.rollback()

    def close(self):
        """Delegates close directly to underlying connection."""
        return self.raw_connection.close()

    def __enter__(self) -> "ETPDatabaseProxy":
        if hasattr(self.raw_connection, "__enter__"):
            self.raw_connection.__enter__()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> Any:
        if hasattr(self.raw_connection, "__exit__"):
            return self.raw_connection.__exit__(exc_type, exc_val, exc_tb)
        if exc_type:
            self.rollback()
        else:
            self.commit()

    def __getattr__(self, name: str) -> Any:
        """Transparently forwards any other attributes to the raw connection."""
        return getattr(self.raw_connection, name)

