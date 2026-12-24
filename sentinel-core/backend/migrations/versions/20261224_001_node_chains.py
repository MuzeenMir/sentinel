"""Add node_chains: attack chains correlated from host exec events.

One row per chain, written by the chain worker (ai-engine/chain_worker.py) as
the owner role. ``sentinel_app`` gets SELECT only, matching ``node_alerts``:
nothing app-facing may alter detection evidence.

``anchor_event_id`` is the stream id of the chain's first signal and
``event_ids`` lists all of them. Together they let a writer recognise an older
row that a grown chain has absorbed, without keeping state between runs.

Revision ID: 20261224_001_node_chains
Revises: 20260707_001_node_alert_triage
Create Date: 2026-12-24
"""

from __future__ import annotations

from typing import Union

import sqlalchemy as sa
from alembic import op

revision: str = "20261224_001_node_chains"
down_revision: Union[str, None] = "20260707_001_node_alert_triage"
branch_labels = None
depends_on = None


def upgrade() -> None:
    jsonb = sa.dialects.postgresql.JSONB
    op.create_table(
        "node_chains",
        sa.Column("id", sa.BigInteger, primary_key=True, autoincrement=True),
        sa.Column("chain_id", sa.dialects.postgresql.UUID, unique=True, nullable=False),
        sa.Column("anchor_event_id", sa.String(128), nullable=False),
        sa.Column("hostname", sa.String(255), nullable=False),
        sa.Column("status", sa.String(20), server_default="open", nullable=False),
        sa.Column("merged_into", sa.dialects.postgresql.UUID),
        sa.Column("origin", sa.String(20), nullable=False),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("score", sa.Numeric(5, 4), nullable=False),
        sa.Column("title", sa.Text, nullable=False),
        sa.Column("tactics", jsonb, nullable=False),
        sa.Column("techniques", jsonb, nullable=False),
        sa.Column("event_ids", jsonb, nullable=False),
        sa.Column("step_count", sa.Integer, nullable=False),
        sa.Column("graph", jsonb, nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("detected_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("first_alert_at", sa.DateTime(timezone=True)),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('open', 'merged')", name="ck_node_chains_status"
        ),
        sa.CheckConstraint(
            "origin IN ('alert', 'emergent')", name="ck_node_chains_origin"
        ),
    )
    op.create_index(
        "idx_node_chains_open_last_seen",
        "node_chains",
        ["status", sa.text("last_seen DESC")],
    )
    op.create_index("idx_node_chains_anchor", "node_chains", ["anchor_event_id"])
    op.execute("""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_app') THEN
                GRANT SELECT ON node_chains TO sentinel_app;
            END IF;
        END
        $$;
    """)


def downgrade() -> None:
    op.drop_table("node_chains")
