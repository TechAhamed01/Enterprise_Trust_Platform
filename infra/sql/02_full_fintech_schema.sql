CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- 1. roles
CREATE TABLE roles (
    role_id VARCHAR(32) PRIMARY KEY,
    role_name VARCHAR(64) NOT NULL UNIQUE,
    permissions JSONB
);

-- 2. users
CREATE TABLE users (
    user_id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    username VARCHAR(64) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role_id VARCHAR(32) REFERENCES roles(role_id),
    status VARCHAR(32) DEFAULT 'ACTIVE',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 3. user_profiles
CREATE TABLE user_profiles (
    profile_id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID REFERENCES users(user_id) ON DELETE CASCADE,
    full_name VARCHAR(128) NOT NULL,
    email VARCHAR(128) UNIQUE NOT NULL,
    phone_number VARCHAR(32) UNIQUE,
    address TEXT,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 4. kyc_records
CREATE TABLE kyc_records (
    kyc_id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID REFERENCES users(user_id) ON DELETE CASCADE,
    document_type VARCHAR(64) NOT NULL,
    document_number VARCHAR(128) NOT NULL UNIQUE,
    status VARCHAR(32) DEFAULT 'PENDING',
    verified_at TIMESTAMP WITH TIME ZONE
);

-- 5. bank_accounts
CREATE TABLE bank_accounts (
    account_id VARCHAR(32) PRIMARY KEY,
    user_id UUID REFERENCES users(user_id) ON DELETE CASCADE,
    account_type VARCHAR(32) NOT NULL,
    bank_name VARCHAR(128) NOT NULL,
    ifsc_code VARCHAR(32) NOT NULL,
    balance NUMERIC(15, 4) NOT NULL DEFAULT 0.0000,
    status VARCHAR(32) DEFAULT 'ACTIVE',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 6. wallets
CREATE TABLE wallets (
    wallet_id VARCHAR(32) PRIMARY KEY,
    user_id UUID REFERENCES users(user_id) ON DELETE CASCADE,
    balance NUMERIC(15, 4) NOT NULL DEFAULT 0.0000,
    status VARCHAR(32) DEFAULT 'ACTIVE',
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 7. beneficiaries
CREATE TABLE beneficiaries (
    beneficiary_id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID REFERENCES users(user_id) ON DELETE CASCADE,
    beneficiary_account_id VARCHAR(32) NOT NULL,
    beneficiary_name VARCHAR(128) NOT NULL,
    ifsc_code VARCHAR(32) NOT NULL,
    status VARCHAR(32) DEFAULT 'ACTIVE',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 8. transactions
CREATE TABLE transactions (
    transaction_id VARCHAR(64) PRIMARY KEY,
    sender_account_id VARCHAR(32) REFERENCES bank_accounts(account_id),
    receiver_account_id VARCHAR(32),
    amount NUMERIC(15, 4) NOT NULL CHECK (amount > 0),
    transaction_type VARCHAR(32) NOT NULL,
    status VARCHAR(32) DEFAULT 'PENDING',
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 9. transaction_details
CREATE TABLE transaction_details (
    detail_id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    transaction_id VARCHAR(64) REFERENCES transactions(transaction_id) ON DELETE CASCADE,
    remarks TEXT,
    reference_number VARCHAR(128),
    fee NUMERIC(15, 4) DEFAULT 0.0000
);

-- 10. cards
CREATE TABLE cards (
    card_id VARCHAR(32) PRIMARY KEY,
    user_id UUID REFERENCES users(user_id) ON DELETE CASCADE,
    card_number_hash VARCHAR(255) NOT NULL,
    card_type VARCHAR(32) NOT NULL,
    expiry_date DATE NOT NULL,
    status VARCHAR(32) DEFAULT 'ACTIVE',
    issued_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 11. loans
CREATE TABLE loans (
    loan_id VARCHAR(32) PRIMARY KEY,
    user_id UUID REFERENCES users(user_id) ON DELETE CASCADE,
    loan_amount NUMERIC(15, 4) NOT NULL,
    outstanding_balance NUMERIC(15, 4) NOT NULL,
    interest_rate NUMERIC(5, 2) NOT NULL,
    status VARCHAR(32) DEFAULT 'ACTIVE',
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 12. investments
CREATE TABLE investments (
    investment_id VARCHAR(32) PRIMARY KEY,
    user_id UUID REFERENCES users(user_id) ON DELETE CASCADE,
    fund_name VARCHAR(128) NOT NULL,
    units NUMERIC(15, 4) NOT NULL,
    nav NUMERIC(15, 4) NOT NULL,
    current_value NUMERIC(15, 4) NOT NULL,
    status VARCHAR(32) DEFAULT 'ACTIVE'
);

-- 13. sip_records
CREATE TABLE sip_records (
    sip_id VARCHAR(32) PRIMARY KEY,
    investment_id VARCHAR(32) REFERENCES investments(investment_id) ON DELETE CASCADE,
    installment_amount NUMERIC(15, 4) NOT NULL,
    frequency VARCHAR(32) NOT NULL,
    next_due_date DATE NOT NULL,
    status VARCHAR(32) DEFAULT 'ACTIVE'
);

-- 14. bill_payments
CREATE TABLE bill_payments (
    bill_id VARCHAR(32) PRIMARY KEY,
    user_id UUID REFERENCES users(user_id) ON DELETE CASCADE,
    biller_name VARCHAR(128) NOT NULL,
    amount NUMERIC(15, 4) NOT NULL,
    due_date DATE,
    status VARCHAR(32) DEFAULT 'PENDING',
    paid_at TIMESTAMP WITH TIME ZONE
);

-- 15. notifications
CREATE TABLE notifications (
    notification_id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID REFERENCES users(user_id) ON DELETE CASCADE,
    message TEXT NOT NULL,
    is_read BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);

-- 16. sessions
CREATE TABLE sessions (
    session_id VARCHAR(64) PRIMARY KEY,
    user_id UUID REFERENCES users(user_id) ON DELETE CASCADE,
    ip_address VARCHAR(45),
    login_time TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    logout_time TIMESTAMP WITH TIME ZONE,
    status VARCHAR(32) DEFAULT 'ACTIVE'
);

-- 17. audit_logs
CREATE TABLE audit_logs (
    log_id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    session_id VARCHAR(64),
    user_id UUID,
    operation VARCHAR(64) NOT NULL,
    target_table VARCHAR(64) NOT NULL,
    target_record_id VARCHAR(128) NOT NULL,
    old_value JSONB,
    new_value JSONB,
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    ip_address VARCHAR(45)
);

-- Apply final grants
GRANT ALL PRIVILEGES ON ALL TABLES IN SCHEMA public TO etp_app_user;
