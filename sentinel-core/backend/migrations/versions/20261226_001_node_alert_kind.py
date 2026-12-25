"""Add command and kind to node_alerts, to group repeats and say what was run.

``command`` is what was run, with common secret formats masked and cut to a
readable length. Alerts from before have none. ``detail`` keeps the original.

``kind`` is the same for alerts that say the same thing about the same program:
finding, severity, program, user and host, but not the command. The database
works it out, so no writer can get it wrong.

``sentinel_app`` reads both through its SELECT on the table. Adding ``kind``
rewrites the table, which takes well under a second per 100,000 alerts.

Revision ID: 20261226_001_node_alert_kind
Revises: 20261225_002_node_expected
Create Date: 2026-12-26
"""

from __future__ import annotations

from typing import Union

import sqlalchemy as sa
from alembic import op

revision: str = "20261226_001_node_alert_kind"
down_revision: Union[str, None] = "20261225_002_node_expected"
branch_labels = None
depends_on = None

# Lengths first, so that no program can choose names that look like another's.
_PARTS = ("severity", "comm", "exe", "uid::text", "hostname", "summary")
_KIND = (
    "md5("
    + " || ".join(
        f"coalesce(length({part})::text || ':' || {part}, '-')" for part in _PARTS
    )
    + ")"
)


def upgrade() -> None:
    op.add_column("node_alerts", sa.Column("command", sa.Text))
    op.add_column(
        "node_alerts",
        sa.Column("kind", sa.String(32), sa.Computed(_KIND, persisted=True)),
    )
    op.create_index("idx_node_alerts_kind", "node_alerts", ["kind", "id"])


def downgrade() -> None:
    op.drop_index("idx_node_alerts_kind", "node_alerts")
    op.drop_column("node_alerts", "kind")
    op.drop_column("node_alerts", "command")
