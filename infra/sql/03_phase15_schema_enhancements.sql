-- ============================================================================
-- Enterprise Trust Platform (ETP) — Phase 15 Schema Enhancements
-- File: infra/sql/03_phase15_schema_enhancements.sql
-- Description: Non-destructive migration adding Module 14-16 tables, card display
--              fields, performance indexes, and audit least-privilege grants.
-- ============================================================================

-- Ensure uuid-ossp extension is enabled
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- ----------------------------------------------------------------------------
-- 1. Cards Table Masking Enhancements (PCI-DSS Inspired Minimization)
-- Never store full PAN, CVV, or PINs. Only store last 4 digits for UI display.
-- ----------------------------------------------------------------------------
ALTER TABLE cards ADD COLUMN IF NOT EXISTS card_last4 VARCHAR(4);
ALTER TABLE cards ADD COLUMN IF NOT EXISTS card_network VARCHAR(32);

-- ----------------------------------------------------------------------------
-- 2. New FinTech Module Tables
-- ----------------------------------------------------------------------------

-- Table: budgets (Module 14: Budgeting & Spending Analytics)
CREATE TABLE IF NOT EXISTS budgets (
    budget_id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID REFERENCES users(user_id) ON DELETE CASCADE,
    category VARCHAR(64) NOT NULL,
    monthly_limit NUMERIC(15, 4) NOT NULL CHECK (monthly_limit > 0),
    month_year VARCHAR(7) NOT NULL, -- Format: YYYY-MM
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT uq_user_category_month UNIQUE (user_id, category, month_year)
);

-- Table: support_tickets (Customer Support & Inquiries)
CREATE TABLE IF NOT EXISTS support_tickets (
    ticket_id VARCHAR(32) PRIMARY KEY,
    user_id UUID REFERENCES users(user_id) ON DELETE CASCADE,
    subject VARCHAR(255) NOT NULL,
    category VARCHAR(64) NOT NULL,
    message TEXT NOT NULL,
    status VARCHAR(32) DEFAULT 'OPEN', -- OPEN, IN_PROGRESS, RESOLVED, CLOSED
    priority VARCHAR(32) DEFAULT 'MEDIUM', -- LOW, MEDIUM, HIGH, URGENT
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- Table: fraud_alerts (Module 16: Fraud & AML Screening Prototype)
CREATE TABLE IF NOT EXISTS fraud_alerts (
    alert_id VARCHAR(32) PRIMARY KEY,
    transaction_id VARCHAR(64) REFERENCES transactions(transaction_id) ON DELETE SET NULL,
    user_id UUID REFERENCES users(user_id) ON DELETE CASCADE,
    rule_name VARCHAR(128) NOT NULL,
    severity VARCHAR(32) NOT NULL DEFAULT 'HIGH', -- LOW, MEDIUM, HIGH, CRITICAL
    risk_score INT NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
    details JSONB,
    status VARCHAR(32) DEFAULT 'NEW', -- NEW, INVESTIGATING, DISMISSED, CONFIRMED_FRAUD
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- ----------------------------------------------------------------------------
-- 3. Query Optimization and Foreign-Key Indexes
-- Eliminates table scans on user foreign keys and transaction histories.
-- ----------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role_id);
CREATE INDEX IF NOT EXISTS idx_user_profiles_user ON user_profiles(user_id);
CREATE INDEX IF NOT EXISTS idx_kyc_user ON kyc_records(user_id);
CREATE INDEX IF NOT EXISTS idx_bank_accounts_user ON bank_accounts(user_id);
CREATE INDEX IF NOT EXISTS idx_wallets_user ON wallets(user_id);
CREATE INDEX IF NOT EXISTS idx_beneficiaries_user ON beneficiaries(user_id);
CREATE INDEX IF NOT EXISTS idx_cards_user ON cards(user_id);
CREATE INDEX IF NOT EXISTS idx_loans_user ON loans(user_id);
CREATE INDEX IF NOT EXISTS idx_investments_user ON investments(user_id);
CREATE INDEX IF NOT EXISTS idx_sip_records_investment ON sip_records(investment_id);
CREATE INDEX IF NOT EXISTS idx_bill_payments_user ON bill_payments(user_id);
CREATE INDEX IF NOT EXISTS idx_notifications_user_read ON notifications(user_id, is_read);
CREATE INDEX IF NOT EXISTS idx_sessions_user_status ON sessions(user_id, status);
CREATE INDEX IF NOT EXISTS idx_transactions_sender_time ON transactions(sender_account_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_transactions_receiver_time ON transactions(receiver_account_id, timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_budgets_user_month ON budgets(user_id, month_year);
CREATE INDEX IF NOT EXISTS idx_support_tickets_user ON support_tickets(user_id);
CREATE INDEX IF NOT EXISTS idx_fraud_alerts_user ON fraud_alerts(user_id);

-- ----------------------------------------------------------------------------
-- 4. Monitor Daemon Dedicated Index
-- Optimizes scripts/run_db_monitor.py query:
--   SELECT new_value FROM audit_logs
--   WHERE target_table = 'bank_accounts' AND target_record_id = %s
--   ORDER BY timestamp DESC LIMIT 1
-- ----------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_audit_logs_lookup ON audit_logs(target_table, target_record_id, timestamp DESC);

-- ----------------------------------------------------------------------------
-- 5. Least-Privilege Role Hardening for etp_app_user
-- Grants required operational privileges on new tables while revoking
-- destructive operations (UPDATE, DELETE, TRUNCATE) on audit_logs.
-- ----------------------------------------------------------------------------
GRANT SELECT, INSERT, UPDATE, DELETE ON budgets, support_tickets, fraud_alerts TO etp_app_user;

-- Revoke destructive permissions on audit_logs from etp_app_user
REVOKE UPDATE, DELETE, TRUNCATE ON audit_logs FROM etp_app_user;

-- Ensure SELECT and INSERT remain granted on audit_logs for logging and monitoring
GRANT SELECT, INSERT ON audit_logs TO etp_app_user;
