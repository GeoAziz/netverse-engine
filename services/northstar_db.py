import os
from typing import Any, Dict, List, Optional
import psycopg
from psycopg.rows import dict_row


def get_database_url() -> Optional[str]:
    return os.getenv("DATABASE_URL")


def is_db_configured() -> bool:
    return bool(get_database_url())


def query_all(sql: str, params: tuple = ()) -> List[Dict[str, Any]]:
    url = get_database_url()
    if not url:
        return []
    with psycopg.connect(url, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            cur.execute(sql, params)
            return list(cur.fetchall())


def execute_sql(sql: str, params: tuple = ()) -> None:
    url = get_database_url()
    if not url:
        return
    with psycopg.connect(url) as conn:
        with conn.cursor() as cur:
            cur.execute(sql, params)
        conn.commit()
