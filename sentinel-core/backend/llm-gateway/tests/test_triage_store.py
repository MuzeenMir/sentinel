"""Tests for the pending-proposal read model (approval queue backend)."""

from __future__ import annotations

import json
from datetime import datetime, timezone

from triage_store import PENDING_COLS, list_pending_proposals


def _row(
    alert_id=2,
    severity="critical",
    comm="nc",
    exe="/usr/bin/nc",
    hostname="host-1",
    summary="offensive tool 'nc'",
    triage_text="Reverse shell tooling [node_alert:2].",
    citations=None,
    proposal=None,
    created_at=None,
):
    return (
        alert_id,
        severity,
        comm,
        exe,
        hostname,
        summary,
        triage_text,
        json.dumps(citations if citations is not None else ["node_alert:2"]),
        json.dumps(
            proposal
            if proposal is not None
            else {
                "proposal_id": "proposal:abc",
                "action_type": "quarantine",
                "reversible": True,
                "executed": False,
                "signature": "sig",
            }
        ),
        created_at or datetime(2026, 7, 7, 12, 0, tzinfo=timezone.utc),
        "nc -e /bin/sh",
        "ab" * 16,
        1,
        alert_id,
    )


class FakeCursor:
    def __init__(self, rows):
        self._rows = rows
        self.executed = None

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def execute(self, sql, params=None):
        self.executed = (sql, params)

    def fetchall(self):
        return self._rows


class FakeConn:
    def __init__(self, rows):
        self.cur = FakeCursor(rows)

    def cursor(self):
        return self.cur


def test_lists_pending_proposals_with_alert_context():
    conn = FakeConn([_row(alert_id=2)])

    out = list_pending_proposals(conn, limit=25)

    assert len(out) == 1
    item = out[0]
    assert item["alert_id"] == 2
    assert item["severity"] == "critical"
    assert item["comm"] == "nc"
    assert item["triage_text"] == "Reverse shell tooling [node_alert:2]."
    assert item["citations"] == ["node_alert:2"]
    # The signed proposal is returned as an object the UI can confirm as-is.
    assert item["proposal"]["proposal_id"] == "proposal:abc"
    assert item["proposal"]["executed"] is False
    assert item["proposal"]["reversible"] is True
    assert "created_at" in item


def test_created_at_is_serialized_to_iso_string():
    conn = FakeConn([_row()])
    out = list_pending_proposals(conn)
    assert out[0]["created_at"] == "2026-07-07T12:00:00+00:00"


def test_query_lists_every_proposal_but_only_grounded_text():
    conn = FakeConn([])
    list_pending_proposals(conn, limit=10)
    sql, params = conn.cur.executed
    flat = " ".join(sql.split())
    assert "FROM node_alert_triage" in flat
    assert "proposal IS NOT NULL" in flat
    # Not only explained ones: making the model fail must not hide a proposal,
    # but text it failed to ground must not be shown either.
    assert "status = 'triaged'" not in flat
    assert "x.grounded AND" in flat and "t.triage_text" not in flat
    assert flat.endswith("l.alert_id DESC")
    assert params == (10,)


def test_query_excludes_expired_proposals():
    # A proposal is only confirmable within issued_at + ttl_seconds (the
    # signature TTL the enforcement boundary enforces). Expired ones would
    # just fail confirmation, so the queue must not list them — this is
    # also what drains the queue: nothing transitions a row on confirm, the
    # TTL window closing is what retires it.
    conn = FakeConn([])
    list_pending_proposals(conn)
    sql, _params = conn.cur.executed
    flat = " ".join(sql.split())
    assert "t.proposal->>'issued_at'" in flat
    assert "t.proposal->>'ttl_seconds'" in flat
    assert "EXTRACT(EPOCH FROM CURRENT_TIMESTAMP)" in flat


def test_limit_is_clamped_to_a_sane_maximum():
    conn = FakeConn([])
    list_pending_proposals(conn, limit=10_000)
    _sql, params = conn.cur.executed
    assert params == (200,)


def test_all_pending_cols_are_mapped():
    conn = FakeConn([_row()])
    out = list_pending_proposals(conn)
    assert set(PENDING_COLS) <= set(out[0].keys())
