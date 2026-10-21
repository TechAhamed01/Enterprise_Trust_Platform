-- ============================================================================
-- Enterprise Trust Platform (ETP) — Phase 15 KYC Schema Patch
-- File: infra/sql/04_phase15_kyc_schema_patch.sql
-- Description: Non-destructive migration adding created_at timestamp to kyc_records
--              to track document submission time in Operations KYC Queue.
-- ============================================================================

-- 1. Add created_at column with default CURRENT_TIMESTAMP
ALTER TABLE kyc_records ADD COLUMN IF NOT EXISTS created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP;

-- 2. Backfill existing records safely
-- For verified records, use verified_at; for pending records, use user registration time
UPDATE kyc_records 
SET created_at = COALESCE(verified_at, (SELECT created_at FROM users WHERE users.user_id = kyc_records.user_id), CURRENT_TIMESTAMP)
WHERE created_at IS NULL;

-- 3. Add index on kyc_records(created_at DESC) for queue performance
CREATE INDEX IF NOT EXISTS idx_kyc_created_at ON kyc_records(created_at DESC);

-- 4. Ensure permissions for etp_app_user
GRANT SELECT, INSERT, UPDATE, DELETE ON kyc_records TO etp_app_user;
