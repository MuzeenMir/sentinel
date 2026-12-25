"""Add node_expected: activity an admin has said is normal on this node.

Each row covers one directory below a world-writable one, for one user id, for
a limited time. What it covers there is only that a program was started or made
executable; see ai-engine/expected.py.

Rows are never deleted. The detector and the chain worker replay old events, and
an event has to be judged by what applied when it happened. ``sentinel_app`` may
add a row and end one, but not change what a row covers or bring one back. Counting how often a row
was used is left to the detector, which connects as the owner.

Revision ID: 20261225_002_node_expected
Revises: 20261225_001_node_alert_status
Create Date: 2026-12-25
"""

from __future__ import annotations

from typing import Union

import sqlalchemy as sa
from alembic import op

revision: str = "20261225_002_node_expected"
down_revision: Union[str, None] = "20261225_001_node_alert_status"
branch_labels = None
depends_on = None


def upgrade() -> None:
    now = sa.text("CURRENT_TIMESTAMP")
    op.create_table(
        "node_expected",
        sa.Column("id", sa.BigInteger, primary_key=True, autoincrement=True),
        sa.Column("path_prefix", sa.String(512), nullable=False),
        sa.Column("uid", sa.BigInteger, nullable=False),
        sa.Column("reason", sa.String(500), nullable=False),
        sa.Column("created_by", sa.String(255), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=now,
            nullable=False,
        ),
        sa.Column("ends_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ended_by", sa.String(255)),
        sa.Column("times_used", sa.BigInteger, server_default="0", nullable=False),
        sa.Column("last_used_at", sa.DateTime(timezone=True)),
        # The API checks more. This is what must hold whoever writes a row.
        sa.CheckConstraint(
            r"path_prefix ~ '^(/tmp|/var/tmp|/dev/shm)/([^/]{3}|[^/]+/)'"
            r" AND path_prefix !~ '/\.\.?(/|$)'",
            name="ck_node_expected_path",
        ),
        sa.CheckConstraint(
            "ends_at <= created_at + interval '366 days'", name="ck_node_expected_end"
        ),
    )
    op.execute("""
        CREATE FUNCTION node_expected_only_ends() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.ends_at > OLD.ends_at OR (
                OLD.ended_by IS NOT NULL
                AND (NEW.ended_by, NEW.ends_at)
                    IS DISTINCT FROM (OLD.ended_by, OLD.ends_at)
            ) THEN
                RAISE EXCEPTION 'expected activity can only be ended, once'
                    USING ERRCODE = 'check_violation';
            END IF;
            RETURN NEW;
        END
        $$;
        CREATE TRIGGER node_expected_only_ends
            BEFORE UPDATE OF ends_at, ended_by ON node_expected
            FOR EACH ROW EXECUTE FUNCTION node_expected_only_ends();
    """)
    op.execute("""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_app') THEN
                -- Whatever default privileges this database may have.
                REVOKE ALL ON node_expected FROM sentinel_app;
                REVOKE ALL ON SEQUENCE node_expected_id_seq FROM sentinel_app;
                GRANT SELECT,
                      INSERT (path_prefix, uid, reason, created_by, ends_at),
                      UPDATE (ends_at, ended_by)
                    ON node_expected TO sentinel_app;
                GRANT USAGE ON SEQUENCE node_expected_id_seq TO sentinel_app;
            END IF;
        END
        $$;
    """)


def downgrade() -> None:
    op.drop_table("node_expected")
    op.execute("DROP FUNCTION node_expected_only_ends()")
