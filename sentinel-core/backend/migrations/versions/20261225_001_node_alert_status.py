"""Add node_alert_status: what an operator has decided about a node alert.

``node_alerts`` is detection evidence and stays read-only to ``sentinel_app``
(20260703_001), so the decision lives in its own table. No row means nobody has
handled the alert yet. History is in ``audit_log``; this table holds only the
latest decision.

The app role may add a decision and change it, but not delete one or move it to
another alert. That "resolved" is final is up to the API (alert_store.py).

Revision ID: 20261225_001_node_alert_status
Revises: 20261224_001_node_chains
Create Date: 2026-12-25
"""

from __future__ import annotations

from typing import Union

import sqlalchemy as sa
from alembic import op

revision: str = "20261225_001_node_alert_status"
down_revision: Union[str, None] = "20261224_001_node_chains"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "node_alert_status",
        sa.Column(
            "alert_id",
            sa.BigInteger,
            sa.ForeignKey("node_alerts.id", ondelete="CASCADE"),
            primary_key=True,
            autoincrement=False,
        ),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("changed_by", sa.String(255), nullable=False),
        sa.Column(
            "changed_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("CURRENT_TIMESTAMP"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('acknowledged', 'resolved')", name="ck_node_alert_status"
        ),
    )
    op.execute("""
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_app') THEN
                -- Whatever default privileges this database may have.
                REVOKE ALL ON node_alert_status FROM sentinel_app;
                GRANT SELECT, INSERT, UPDATE (status, changed_by, changed_at)
                    ON node_alert_status TO sentinel_app;
            END IF;
        END
        $$;
    """)


def downgrade() -> None:
    op.drop_table("node_alert_status")
