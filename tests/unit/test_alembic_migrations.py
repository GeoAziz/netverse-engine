import os
from pathlib import Path
import subprocess
import sys


ENGINE_ROOT = Path(__file__).resolve().parents[2]


def test_initial_postgresql_migration_generates_sql_without_database_access():
    env = {
        **os.environ,
        "DATABASE_URL": "postgresql+psycopg://netverse@localhost/netverse",
    }
    result = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head", "--sql"],
        cwd=ENGINE_ROOT,
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )

    assert "CREATE TABLE IF NOT EXISTS organizations" in result.stdout
    assert "CREATE TABLE IF NOT EXISTS agent_revocations" in result.stdout
