import os
import re
import pytest

def get_migration_sql():
    sql_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../infra/sql/03_phase15_schema_enhancements.sql"))
    assert os.path.exists(sql_path), f"Migration file not found at {sql_path}"
    with open(sql_path, "r", encoding="utf-8") as f:
        return f.read()

def test_migration_is_non_destructive():
    sql = get_migration_sql()
    # Strip comments
    clean_lines = [line for line in sql.splitlines() if not line.strip().startswith("--")]
    clean_sql = " \n".join(clean_lines).upper()

    # Must NOT contain destructive drops or truncates
    assert "DROP TABLE" not in clean_sql, "Migration contains destructive DROP TABLE"
    assert "DROP COLUMN" not in clean_sql, "Migration contains destructive DROP COLUMN"
    assert "TRUNCATE TABLE" not in clean_sql, "Unsafe TRUNCATE TABLE statement found"

def test_migration_idempotency_keywords():
    sql = get_migration_sql()
    clean_lines = [line.strip() for line in sql.splitlines() if not line.strip().startswith("--") and line.strip()]
    clean_sql = " ".join(clean_lines)

    # All CREATE TABLE must use IF NOT EXISTS
    create_tables = re.findall(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(\w+)", clean_sql, re.IGNORECASE)
    assert len(create_tables) >= 3, f"Expected at least 3 CREATE TABLE statements, found {len(create_tables)}"
    assert clean_sql.upper().count("CREATE TABLE IF NOT EXISTS") == len(create_tables)

    # All CREATE INDEX must use IF NOT EXISTS
    create_indexes = re.findall(r"CREATE\s+INDEX\s+(?:IF\s+NOT\s+EXISTS\s+)?(\w+)\s+ON", clean_sql, re.IGNORECASE)
    assert len(create_indexes) >= 15, f"Expected at least 15 CREATE INDEX statements, found {len(create_indexes)}"
    assert clean_sql.upper().count("CREATE INDEX IF NOT EXISTS") == len(create_indexes)

    # All ALTER TABLE ADD COLUMN must use IF NOT EXISTS
    add_columns = re.findall(r"ADD\s+COLUMN\s+(?:IF\s+NOT\s+EXISTS\s+)?(\w+)", clean_sql, re.IGNORECASE)
    assert len(add_columns) >= 2, f"Expected at least 2 ADD COLUMN statements, found {len(add_columns)}"
    assert clean_sql.upper().count("ADD COLUMN IF NOT EXISTS") == len(add_columns)

def test_migration_defines_required_entities():
    sql = get_migration_sql().lower()
    
    # Required tables
    assert "create table if not exists budgets" in sql
    assert "create table if not exists support_tickets" in sql
    assert "create table if not exists fraud_alerts" in sql

    # Required card fields (masking & scheme)
    assert "add column if not exists card_last4" in sql
    assert "add column if not exists card_network" in sql

    # Monitor query optimization index
    assert "idx_audit_logs_lookup on audit_logs(target_table, target_record_id, timestamp desc)" in sql

def test_migration_least_privilege_audit_grants():
    sql = get_migration_sql().upper()

    # Destructive operations revoked from etp_app_user on audit_logs
    assert "REVOKE UPDATE, DELETE, TRUNCATE ON AUDIT_LOGS FROM ETP_APP_USER" in sql
    # Preserves SELECT and INSERT for app logging and monitor daemon
    assert "GRANT SELECT, INSERT ON AUDIT_LOGS TO ETP_APP_USER" in sql

def get_kyc_migration_sql():
    sql_path = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../infra/sql/04_phase15_kyc_schema_patch.sql"))
    assert os.path.exists(sql_path), f"KYC migration file not found at {sql_path}"
    with open(sql_path, "r", encoding="utf-8") as f:
        return f.read()

def test_kyc_migration_is_non_destructive():
    sql = get_kyc_migration_sql().upper()
    assert "DROP TABLE" not in sql
    assert "DROP COLUMN" not in sql
    assert "TRUNCATE" not in sql

def test_kyc_migration_idempotency_and_entities():
    sql = get_kyc_migration_sql().lower()
    assert "add column if not exists created_at" in sql
    assert "create index if not exists idx_kyc_created_at" in sql
    assert "grant select, insert, update, delete on kyc_records to etp_app_user" in sql
