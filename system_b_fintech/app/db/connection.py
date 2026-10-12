import psycopg2
from psycopg2.extras import RealDictCursor
from app.config import get_db_url

class DatabaseAdapter:
    def __init__(self):
        self.conn_str = get_db_url()

    def get_connection(self):
        return psycopg2.connect(self.conn_str)

    def execute_query(self, query, params=None):
        with self.get_connection() as conn:
            with conn.cursor(cursor_factory=RealDictCursor) as cur:
                cur.execute(query, params)
                if cur.description:
                    return cur.fetchall()
                conn.commit()
                return []
