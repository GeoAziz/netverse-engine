"""Apply the canonical initial PostgreSQL schema.

Revision ID: 0001_initial_schema
Revises:
"""

from pathlib import Path

from alembic import op

revision = "0001_initial_schema"
down_revision = None
branch_labels = None
depends_on = None


def upgrade():
    schema_path = Path(__file__).resolve().parents[1] / "001_initial_schema.sql"
    for statement in schema_path.read_text(encoding="utf-8").split(";"):
        if statement.strip():
            op.execute(statement)


def downgrade():
    for table in (
        "audit_events",
        "enforcement_policies",
        "investigations",
        "incidents",
        "device_sightings",
        "devices",
        "agent_revocations",
        "agents",
        "networks",
        "users",
        "organizations",
    ):
        op.execute(f"DROP TABLE IF EXISTS {table}")
