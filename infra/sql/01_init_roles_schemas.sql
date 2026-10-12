-- Role for the Tkinter application
CREATE ROLE etp_app_user WITH LOGIN PASSWORD 'etp_app_password';

-- Grant privileges (Assumes we are running in etp_db which is created by POSTGRES_DB)
GRANT ALL PRIVILEGES ON DATABASE etp_db TO etp_app_user;
