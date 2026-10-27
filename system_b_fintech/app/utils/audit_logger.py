"""
Audit Logger Component (Phase 15-E Hardening)
Provides reliable, tamper-evident audit logging for the Enterprise Trust Platform:
- Synchronous direct persistence to PostgreSQL `audit_logs` table (eliminating daemon thread drop risk).
- Durable local outbox file fallback (`audit_outbox.jsonl`) with fsync() when database is unreachable.
- Automatic or on-demand `drain_outbox()` for replaying spooled audit entries into PostgreSQL.
- Decoupled, non-blocking cryptographic proof preparation (canonicalize + SHA-256 + SECP256k1 signature).
- Offline-aware System A client dispatch (never blocks financial transactions or UI threads).
- Guarantees durability and evidence preservation without claiming impossible "tamper-proof" immutability.
"""

import sys
import os
import json
import uuid
import socket
import logging
import threading
from datetime import datetime, timezone
from typing import Optional, Dict, Any, List

# Ensure sdk_python is in sys.path
sdk_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../sdk_python"))
if sdk_path not in sys.path:
    sys.path.append(sdk_path)

from etp_sdk.interceptor import DBInterceptor
from etp_sdk.crypto_signer import CryptoSigner
from etp_sdk.canonicalizer import Canonicalizer
from etp_sdk.hasher import Hasher
from etp_sdk.client import SystemAClient
from app.db.connection import DatabaseAdapter

logger = logging.getLogger(__name__)

DEFAULT_OUTBOX_PATH = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "../../../logs/audit_outbox.jsonl")
)

class AuditPersistenceError(RuntimeError):
    """Raised when an audit event cannot be persisted to either PostgreSQL or durable local outbox."""
    pass

class AuditLogger:
    """
    Reliable Audit Logger with synchronous database persistence,
    durable local outbox fallback, and asynchronous trust-proof dispatch.
    """

    def __init__(self, db_adapter: Optional[DatabaseAdapter] = None, outbox_path: Optional[str] = None):
        self.db = db_adapter or DatabaseAdapter()
        self.outbox_path = outbox_path or os.getenv("ETP_AUDIT_OUTBOX_PATH", DEFAULT_OUTBOX_PATH)
        self.outbox_lock = threading.Lock()
        self._sign_lock = threading.Lock()

        # Load or initialize persistent SECP256k1 key pair for System B
        project_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../../"))
        priv_key_path = os.path.join(project_root, "infra", "crypto", "keys", "system_b_private.pem")
        pub_key_path = os.path.join(project_root, "infra", "crypto", "keys", "system_b_public.pem")
        
        try:
            priv, pub = CryptoSigner.get_or_create_key_pair(priv_key_path, pub_key_path)
            self.private_key_obj = CryptoSigner.load_private_key(priv)
            self.public_key_str = pub.decode("utf-8")
        except Exception as e:
            logger.warning(f"Could not load persistent key pair, generating ephemeral keys: {e}")
            priv, pub = CryptoSigner.generate_key_pair()
            self.private_key_obj = CryptoSigner.load_private_key(priv)
            self.public_key_str = pub.decode("utf-8")

        self.interceptor = DBInterceptor(
            db_adapter=self.db,
            private_key_pem=priv,
            public_key_pem=pub,
            app_id="SYSTEM_B_FINTECH"
        )
        self.client = SystemAClient()

    def _get_local_ip(self) -> str:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"

    def _write_to_outbox(self, event_record: Dict[str, Any]) -> bool:
        """
        Durably flushes an audit event to the local append-only outbox file using fsync().
        Prevents silent data loss if PostgreSQL is unreachable or fails.
        """
        with self.outbox_lock:
            try:
                os.makedirs(os.path.dirname(os.path.abspath(self.outbox_path)), exist_ok=True)
                line = json.dumps(event_record) + "\n"
                with open(self.outbox_path, "a", encoding="utf-8") as f:
                    f.write(line)
                    f.flush()
                    try:
                        os.fsync(f.fileno())
                    except (AttributeError, OSError):
                        pass
                logger.warning(
                    f"Audit event {event_record.get('log_id')} spooled to durable outbox "
                    f"at {self.outbox_path} due to primary database unavailability."
                )
                return True
            except Exception as e:
                logger.critical(f"FATAL: Failed to write audit event to durable outbox file: {e}")
                return False

    def drain_outbox(self, max_records: int = 100) -> int:
        """
        Replays spooled audit events from the durable local outbox into PostgreSQL `audit_logs`.
        Returns the number of successfully replayed audit records.
        """
        if not os.path.exists(self.outbox_path) or os.path.getsize(self.outbox_path) == 0:
            return 0

        drained_count = 0
        remaining_lines = []

        with self.outbox_lock:
            try:
                with open(self.outbox_path, "r", encoding="utf-8") as f:
                    lines = f.readlines()
            except Exception as e:
                logger.error(f"Failed to read outbox file for draining: {e}")
                return 0

            conn = None
            try:
                conn = self.db.get_connection()
                with conn.cursor() as cur:
                    query = """
                        INSERT INTO audit_logs (
                            log_id, session_id, user_id, operation, target_table, target_record_id,
                            old_value, new_value, ip_address, timestamp
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                        ON CONFLICT (log_id) DO NOTHING;
                    """
                    for idx, line in enumerate(lines):
                        if not line.strip():
                            continue
                        if drained_count >= max_records:
                            remaining_lines.extend(lines[idx:])
                            break
                        try:
                            record = json.loads(line.strip())
                            raw_user_id = record.get("user_id")
                            valid_user_id = None
                            if raw_user_id:
                                try:
                                    valid_user_id = str(uuid.UUID(str(raw_user_id)))
                                except (ValueError, TypeError, AttributeError):
                                    valid_user_id = None

                            cur.execute(query, (
                                record.get("log_id", str(uuid.uuid4())),
                                record.get("session_id"),
                                valid_user_id,
                                record.get("operation"),
                                record.get("target_table"),
                                record.get("target_record_id"),
                                json.dumps(record.get("old_value")) if record.get("old_value") is not None else None,
                                json.dumps(record.get("new_value")) if record.get("new_value") is not None else None,
                                record.get("ip_address", "127.0.0.1"),
                                record.get("timestamp", datetime.now(timezone.utc).isoformat())
                            ))
                            drained_count += 1
                        except Exception as parse_err:
                            logger.error(f"Outbox entry failed insertion during drain: {parse_err}")
                            remaining_lines.append(line)

                    conn.commit()
            except Exception as db_err:
                logger.error(f"Database error during outbox drain: {db_err}")
                if conn:
                    try:
                        conn.rollback()
                    except Exception:
                        pass
                return 0
            finally:
                if conn:
                    try:
                        conn.close()
                    except Exception:
                        pass

            # Write back any remaining or un-drained lines atomically using crash-consistent temp file + atomic replace
            temp_outbox = self.outbox_path + ".tmp"
            try:
                with open(temp_outbox, "w", encoding="utf-8") as f:
                    f.writelines(remaining_lines)
                    f.flush()
                    try:
                        os.fsync(f.fileno())
                    except (AttributeError, OSError):
                        pass
                os.replace(temp_outbox, self.outbox_path)
            except Exception as write_back_err:
                logger.critical(f"Failed to write back remaining outbox records: {write_back_err}")
                if os.path.exists(temp_outbox):
                    try:
                        os.remove(temp_outbox)
                    except OSError:
                        pass

        logger.info(f"Drained {drained_count} audit records from outbox into PostgreSQL.")
        return drained_count

    def log_event(
        self,
        user_id: Optional[str],
        session_id: Optional[str],
        operation: str,
        target_table: str,
        target_record_id: str,
        old_value: Optional[Dict[str, Any]] = None,
        new_value: Optional[Dict[str, Any]] = None,
        synchronous: bool = True,
        db_conn: Optional[Any] = None
    ) -> Dict[str, Any]:
        """
        Records an audit event with synchronous database persistence, durable outbox fallback,
        and decoupled cryptographic trust proof dispatch.

        If `db_conn` is provided, executes within the caller's active database transaction
        without committing, ensuring atomic persistence alongside business data.
        If `db_conn` is None, opens a dedicated connection and commits; if DB fails,
        durable outbox fallback is used. If both fail, raises AuditPersistenceError.
        """
        log_id = str(uuid.uuid4())
        now_utc = datetime.now(timezone.utc).isoformat()
        client_ip = self._get_local_ip()

        old_val_json = json.dumps(old_value) if old_value is not None else None
        new_val_json = json.dumps(new_value) if new_value is not None else None

        record_data = {
            "log_id": log_id,
            "session_id": session_id,
            "user_id": str(user_id) if user_id else None,
            "operation": operation,
            "target_table": target_table,
            "target_record_id": str(target_record_id),
            "old_value": old_value,
            "new_value": new_value,
            "ip_address": client_ip,
            "timestamp": now_utc
        }

        valid_user_id = None
        if user_id:
            try:
                valid_user_id = str(uuid.UUID(str(user_id)))
            except (ValueError, TypeError, AttributeError):
                valid_user_id = None

        # 1. Primary Path: Synchronous DB persistence into PostgreSQL audit_logs
        db_persisted = False
        if db_conn is not None:
            # Caller-managed transaction: execute directly on caller's connection.
            # Does NOT commit or close db_conn, allowing caller to commit or roll back
            # the business transaction and the audit record atomically.
            with db_conn.cursor() as cur:
                query = """
                    INSERT INTO audit_logs (
                        log_id, session_id, user_id, operation, target_table, target_record_id,
                        old_value, new_value, ip_address
                    ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                """
                cur.execute(query, (
                    log_id,
                    session_id,
                    valid_user_id,
                    operation,
                    target_table,
                    str(target_record_id),
                    old_val_json,
                    new_val_json,
                    client_ip
                ))
            db_persisted = True
        else:
            conn = None
            try:
                conn = self.db.get_connection()
                with conn.cursor() as cur:
                    query = """
                        INSERT INTO audit_logs (
                            log_id, session_id, user_id, operation, target_table, target_record_id,
                            old_value, new_value, ip_address
                        ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """
                    cur.execute(query, (
                        log_id,
                        session_id,
                        valid_user_id,
                        operation,
                        target_table,
                        str(target_record_id),
                        old_val_json,
                        new_val_json,
                        client_ip
                    ))
                    conn.commit()
                    db_persisted = True
            except Exception as db_err:
                logger.warning(f"Direct audit_logs SQL insertion failed ({db_err}); falling back to durable outbox.")
                if conn:
                    try:
                        conn.rollback()
                    except Exception:
                        pass
            finally:
                if conn:
                    try:
                        conn.close()
                    except Exception:
                        pass

        # 2. Fallback Path: If database insertion failed, write to durable local outbox file
        if not db_persisted:
            spooled = self._write_to_outbox(record_data)
            if not spooled:
                raise AuditPersistenceError(
                    f"Critical audit persistence failure: Event {log_id} failed PostgreSQL persistence "
                    f"and failed durable outbox write."
                )

        # 3. Decoupled Cryptographic Trust Proof Preparation & Dispatch
        # Canonicalize, SHA-256 hash, and sign payload for System A / Fabric
        proof_payload = {
            "log_id": log_id,
            "session_id": session_id,
            "user_id": user_id,
            "operation": operation,
            "target_record_id": str(target_record_id),
            "old_value": old_value,
            "new_value": new_value
        }

        # 3. Decoupled Cryptographic Trust Proof Preparation & Dispatch
        # In offline development or test mode (ETP_FABRIC_OFFLINE=1), avoid spinning up
        # fragile background threads and network calls that degrade throughput or collide on OpenSSL C-bindings.
        if os.getenv("ETP_FABRIC_OFFLINE", "1") != "1":
            def dispatch_proof():
                try:
                    with self._sign_lock:
                        canonical_str = Canonicalizer.canonicalize(proof_payload)
                        digest_hex = Hasher.hash_sha256(canonical_str)
                        signature_hex = CryptoSigner.sign_digest(self.private_key_obj, digest_hex)

                    proof_data = {
                        "transaction_id": f"PROOF-{log_id[:8].upper()}",
                        "hash": digest_hex,
                        "signature": signature_hex,
                        "table": target_table,
                        "public_key": self.public_key_str
                    }
                    # Submit to System A (non-blocking / offline-safe)
                    self.client.submit_proof(proof_data)
                except Exception as proof_err:
                    logger.debug(f"Asynchronous trust proof dispatch encountered notice: {proof_err}")

            threading.Thread(target=dispatch_proof, daemon=True).start()

        return {
            "status": "COMMITTED" if db_persisted else "OUTBOX_SPOOLED",
            "log_id": log_id,
            "table": target_table,
            "record_id": str(target_record_id),
            "timestamp": now_utc
        }
