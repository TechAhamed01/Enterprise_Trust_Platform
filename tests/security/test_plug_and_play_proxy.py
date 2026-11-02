"""
Phase 20: Generic Plug-and-Play Database Connection Proxy Tests
Validates:
1. Proxy Transparency: Standard queries, parameters, transactions, and PEP 249 semantics.
2. Automatic Proof & Audit Generation: Mutating queries automatically write atomic audit logs and dispatch SECP256k1 proofs.
3. Rollback Resilience: Rolling back a transaction rolls back both the data change and the audit log.
4. Cross-Domain Table Tamper Detection: Proves end-to-end surveillance detection on arbitrary non-FinTech enterprise tables.
"""

import sys
import os
import uuid
from decimal import Decimal
import pytest
import psycopg2
from psycopg2.extras import RealDictCursor
from fastapi.testclient import TestClient

root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
if root_dir not in sys.path:
    sys.path.insert(0, root_dir)
sdk_dir = os.path.join(root_dir, "sdk_python")
if sdk_dir not in sys.path:
    sys.path.insert(0, sdk_dir)
scripts_dir = os.path.join(root_dir, "scripts")
if scripts_dir not in sys.path:
    sys.path.insert(0, scripts_dir)

from etp_sdk import ETPDatabaseProxy, CryptoSigner
from system_a_trust_core.app.main import app
from system_a_trust_core.app.services.alert_engine import alert_engine
from system_a_trust_core.app.services.redis_adapter import redis_client
from run_db_monitor import DatabaseMonitor

DB_URL = os.getenv(
    "ADMIN_DB_URL",
    "dbname=etp_db user=etp_admin password=etp_admin_password host=localhost port=5433"
)


@pytest.fixture
def test_client():
    return TestClient(app)


@pytest.fixture(autouse=True)
def clean_proxy_test_state():
    """Resets memory caches between tests."""
    if redis_client:
        redis_client.clear_cache()
    alert_engine._memory_incidents.clear()
    alert_engine._memory_fps.clear()
    yield
    if redis_client:
        redis_client.clear_cache()
    alert_engine._memory_incidents.clear()
    alert_engine._memory_fps.clear()


class TestPlugAndPlayProxyPhase20:

    def test_proxy_transparency(self, test_client):
        """
        Requirement D.1: Proxy Transparency Test
        Verifies that standard SQL queries, parameters, transactions, and commit/rollback
        semantics behave identically to an unwrapped psycopg2 connection.
        """
        raw_conn = psycopg2.connect(DB_URL)
        table_name = f"test_transparency_{uuid.uuid4().hex[:8]}"

        try:
            with raw_conn.cursor() as cur:
                cur.execute(
                    f"""
                    CREATE TABLE {table_name} (
                        id VARCHAR(32) PRIMARY KEY,
                        val INT NOT NULL,
                        note TEXT
                    );
                    """
                )
            raw_conn.commit()

            # Wrap connection with ETPDatabaseProxy
            proxy_conn = ETPDatabaseProxy(
                raw_conn,
                test_client=test_client,
                app_id="TEST-TRANSPARENCY-APP"
            )

            # 1. Parameterized INSERT
            with proxy_conn.cursor() as cur:
                cur.execute(
                    f"INSERT INTO {table_name} (id, val, note) VALUES (%s, %s, %s);",
                    ("REC-01", 42, "Initial entry")
                )
            proxy_conn.commit()

            # 2. SELECT and verification
            with proxy_conn.cursor() as cur:
                cur.execute(f"SELECT id, val, note FROM {table_name} WHERE id = %s;", ("REC-01",))
                row = cur.fetchone()
                assert row is not None
                assert row[0] == "REC-01"
                assert row[1] == 42
                assert row[2] == "Initial entry"

                # Cursor properties
                assert cur.rowcount == 1
                assert cur.description is not None
                assert len(cur.description) == 3

        finally:
            with raw_conn.cursor() as cur:
                cur.execute(f"DROP TABLE IF EXISTS {table_name} CASCADE;")
                cur.execute(f"DELETE FROM audit_logs WHERE target_table = '{table_name}';")
            raw_conn.commit()
            raw_conn.close()

    def test_automatic_proof_and_audit_generation(self, test_client):
        """
        Requirement D.2: Automatic Proof & Audit Generation Test
        Executes INSERT and UPDATE through ETPDatabaseProxy.
        Asserts:
        - Rows are inserted into target table.
        - Corresponding records exist in audit_logs without calling audit_logger manually.
        - Valid cryptographic proofs are stored in System A with valid signatures.
        """
        raw_conn = psycopg2.connect(DB_URL)
        table_name = f"test_auto_proof_{uuid.uuid4().hex[:8]}"
        priv_key_path = os.path.join(root_dir, "infra", "crypto", "keys", "system_b_private.pem")

        try:
            with raw_conn.cursor() as cur:
                cur.execute(
                    f"""
                    CREATE TABLE {table_name} (
                        item_id VARCHAR(32) PRIMARY KEY,
                        price NUMERIC(10, 2) NOT NULL,
                        status VARCHAR(20) NOT NULL
                    );
                    """
                )
            raw_conn.commit()

            # ONE-LINE WRAPPER
            proxy_conn = ETPDatabaseProxy(
                raw_conn,
                private_key_path=priv_key_path,
                test_client=test_client,
                app_id="INVENTORY-SERVICE"
            )

            # 1. Automatic Audit on INSERT
            with proxy_conn.cursor() as cur:
                cur.execute(f"INSERT INTO {table_name} VALUES ('ITEM-100', 120.50, 'IN_STOCK');")
            proxy_conn.commit()

            # 2. Automatic Audit on UPDATE
            with proxy_conn.cursor() as cur:
                cur.execute(f"UPDATE {table_name} SET price = 145.00 WHERE item_id = 'ITEM-100';")
            proxy_conn.commit()

            # 3. Assert raw DB table state
            with raw_conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(f"SELECT price, status FROM {table_name} WHERE item_id = 'ITEM-100';")
                row = cur.fetchone()
                assert row is not None
                assert Decimal(str(row["price"])) == Decimal("145.00")

            # 4. Assert audit_logs populated automatically
            with raw_conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(
                    f"""
                    SELECT log_id, operation, target_record_id, old_value, new_value
                    FROM audit_logs
                    WHERE target_table = '{table_name}'
                    ORDER BY timestamp ASC;
                    """
                )
                audit_rows = cur.fetchall()

            assert len(audit_rows) == 2, "Expected exactly 2 automated audit log entries"
            insert_audit = audit_rows[0]
            update_audit = audit_rows[1]

            assert insert_audit["operation"] == "INSERT"
            assert insert_audit["target_record_id"] == "ITEM-100"
            assert insert_audit["old_value"] is None
            assert insert_audit["new_value"]["item_id"] == "ITEM-100"

            assert update_audit["operation"] == "UPDATE"
            assert update_audit["target_record_id"] == "ITEM-100"
            assert Decimal(str(update_audit["old_value"]["price"])) == Decimal("120.50")
            assert Decimal(str(update_audit["new_value"]["price"])) == Decimal("145.00")

            # 5. Assert cryptographic proof in System A
            latest_tx_id = f"PROOF-{update_audit['log_id'][:8].upper()}"
            proof_resp = test_client.get(f"/api/v1/trust/proof/{latest_tx_id}")
            assert proof_resp.status_code == 200
            proof_data = proof_resp.json().get("proof", {})
            assert proof_data["table"] == table_name
            assert "hash" in proof_data
            assert "signature" in proof_data

            # Cryptographic signature validation
            pub_key = CryptoSigner.load_public_key(proxy_conn.public_key_pem.encode("utf-8"))
            is_valid = CryptoSigner.verify_signature(pub_key, proof_data["signature"], proof_data["hash"])
            assert is_valid is True, "Proof stored in System A must have a mathematically valid ECDSA signature."

        finally:
            with raw_conn.cursor() as cur:
                cur.execute(f"DROP TABLE IF EXISTS {table_name} CASCADE;")
                cur.execute(f"DELETE FROM audit_logs WHERE target_table = '{table_name}';")
            raw_conn.commit()
            raw_conn.close()

    def test_rollback_resilience(self, test_client):
        """
        Requirement D.3: Rollback Resilience Test
        Executes a mutating statement and then calls conn.rollback().
        Asserts that neither the table mutation nor the audit record is committed.
        """
        raw_conn = psycopg2.connect(DB_URL)
        table_name = f"test_rollback_{uuid.uuid4().hex[:8]}"

        try:
            with raw_conn.cursor() as cur:
                cur.execute(
                    f"""
                    CREATE TABLE {table_name} (
                        code VARCHAR(32) PRIMARY KEY,
                        amount NUMERIC(10, 2) NOT NULL
                    );
                    """
                )
            raw_conn.commit()

            proxy_conn = ETPDatabaseProxy(
                raw_conn,
                test_client=test_client,
                app_id="BILLING-SERVICE"
            )

            # Mutate and rollback
            with proxy_conn.cursor() as cur:
                cur.execute(f"INSERT INTO {table_name} VALUES ('RB-01', 500.00);")
            proxy_conn.rollback()

            # Assert table is empty
            with raw_conn.cursor() as cur:
                cur.execute(f"SELECT count(*) FROM {table_name} WHERE code = 'RB-01';")
                assert cur.fetchone()[0] == 0, "Rolled back row must NOT exist in target table."

            # Assert audit_logs has NO entry for this rolled back operation
            with raw_conn.cursor() as cur:
                cur.execute(f"SELECT count(*) FROM audit_logs WHERE target_table = '{table_name}';")
                assert cur.fetchone()[0] == 0, "Rolled back audit entry must NOT exist in audit_logs."

        finally:
            with raw_conn.cursor() as cur:
                cur.execute(f"DROP TABLE IF EXISTS {table_name} CASCADE;")
                cur.execute(f"DELETE FROM audit_logs WHERE target_table = '{table_name}';")
            raw_conn.commit()
            raw_conn.close()

    def test_cross_domain_table_tamper_detection(self, test_client):
        """
        Requirement D.4: Cross-Domain Table Tamper Detection Test
        Uses ETPDatabaseProxy on an arbitrary cross-domain table (Healthcare Clinic).
        Tampers with the row directly via raw SQL.
        Asserts DatabaseMonitor detects the mismatch against the automatically generated proof.
        """
        raw_conn = psycopg2.connect(DB_URL)
        table_name = f"clinic_patients_{uuid.uuid4().hex[:8]}"

        try:
            with raw_conn.cursor() as cur:
                cur.execute(
                    f"""
                    CREATE TABLE {table_name} (
                        patient_id VARCHAR(32) PRIMARY KEY,
                        patient_name VARCHAR(64) NOT NULL,
                        copay NUMERIC(10, 2) NOT NULL,
                        status VARCHAR(20) NOT NULL
                    );
                    """
                )
            raw_conn.commit()

            # Dynamically register the cross-domain table into the surveillance registry
            DatabaseMonitor.register_table(
                table_name=table_name,
                pk="patient_id",
                columns=["patient_name", "copay", "status"],
                numeric_columns={"copay"}
            )

            proxy_conn = ETPDatabaseProxy(
                raw_conn,
                test_client=test_client,
                app_id="HEALTHCARE-CLINIC-APP"
            )

            # Legitimate application insertion through proxy
            with proxy_conn.cursor() as cur:
                cur.execute(
                    f"INSERT INTO {table_name} VALUES ('PAT-999', 'Alice Wonderland', 25.00, 'ACTIVE');"
                )
            proxy_conn.commit()

            # Malicious out-of-band direct SQL tampering bypassing proxy
            with raw_conn.cursor() as cur:
                cur.execute(f"UPDATE {table_name} SET copay = 750.00 WHERE patient_id = 'PAT-999';")
            raw_conn.commit()

            # Autonomous Surveillance Reconciliation
            monitor = DatabaseMonitor(conn_str=DB_URL, client=test_client, tables=[table_name])
            discrepancies = monitor.run_single_scan()

            matched = [d for d in discrepancies if d["table"] == table_name and d["record_id"] == "PAT-999"]
            assert len(matched) == 1, "Surveillance engine must detect cross-domain tampering!"
            disc = matched[0]
            assert disc["incident_type"] == "UPDATE_TAMPER"
            assert Decimal(str(disc["expected_state"]["copay"])) == Decimal("25.0000")
            assert Decimal(str(disc["current_state"]["copay"])) == Decimal("750.0000")

        finally:
            with raw_conn.cursor() as cur:
                cur.execute(f"DROP TABLE IF EXISTS {table_name} CASCADE;")
                cur.execute(f"DELETE FROM audit_logs WHERE target_table = '{table_name}';")
            raw_conn.commit()
            raw_conn.close()
