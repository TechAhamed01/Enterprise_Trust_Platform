import os

DB_HOST = os.getenv("DB_HOST", "localhost")
DB_PORT = os.getenv("DB_PORT", "5433")
DB_NAME = os.getenv("DB_NAME", "etp_db")
DB_USER = os.getenv("DB_USER", "etp_app_user")
DB_PASS = os.getenv("DB_PASS", "etp_app_password")

def get_db_url():
    return f"dbname={DB_NAME} user={DB_USER} password={DB_PASS} host={DB_HOST} port={DB_PORT}"
