"""Persistence for reversible firewall enforcement actions.

The policy engine remains Redis-backed. This module stores only the durable
rollback contract for vendor enforcement side effects.
"""

from __future__ import annotations

import json
import os
import uuid
from datetime import datetime
from typing import Any, Callable

import psycopg2
import psycopg2.extras


ConnectFn = Callable[[], Any]


def _connect_pg():
    url = os.environ.get("DATABASE_URL")
    if not url:
        raise RuntimeError("DATABASE_URL is required for enforcement action storage")
    # A stalled database must fail the request, which takes the action back,
    # rather than leave the host changed with no undo record.
    return psycopg2.connect(
        url, connect_timeout=5, options="-c statement_timeout=10000"
    )


class EnforcementActionStore:
    """PostgreSQL store for enforcement rollback records."""

    def __init__(self, connect: ConnectFn | None = None):
        self._connect = connect or _connect_pg

    @classmethod
    def from_env(cls) -> "EnforcementActionStore":
        return cls()

    def create_active_record(
        self,
        *,
        policy_id: str,
        vendor_name: str,
        rules: list[dict[str, Any]],
        apply_result: dict[str, Any],
        expires_at: datetime,
        tenant_id: int | None,
    ) -> dict[str, Any]:
        action_id = f"enf_{uuid.uuid4().hex[:24]}"
        conn = self._connect()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        try:
            if tenant_id is not None:
                cur.execute(
                    "SELECT set_config('app.tenant_id', %(tenant_id)s, true)",
                    {"tenant_id": str(tenant_id)},
                )
            cur.execute(
                """
                INSERT INTO enforcement_actions (
                    tenant_id, action_id, policy_id, vendor_name, rules,
                    apply_result, expires_at, rollback_state,
                    confirmed_permanent
                )
                VALUES (
                    %(tenant_id)s, %(action_id)s, %(policy_id)s,
                    %(vendor_name)s, %(rules)s::jsonb,
                    %(apply_result)s::jsonb, %(expires_at)s,
                    'active', false
                )
                RETURNING
                    action_id, tenant_id, policy_id, vendor_name, rules,
                    apply_result, expires_at, rollback_state,
                    confirmed_permanent
                """,
                {
                    "tenant_id": tenant_id,
                    "action_id": action_id,
                    "policy_id": policy_id,
                    "vendor_name": vendor_name,
                    "rules": json.dumps(rules, default=str),
                    "apply_result": json.dumps(apply_result, default=str),
                    "expires_at": expires_at,
                },
            )
            row = cur.fetchone()
            conn.commit()
            return dict(row)
        except Exception:
            conn.rollback()
            raise
        finally:
            cur.close()
            conn.close()

    def create_pending_record(
        self,
        *,
        policy_id: str,
        vendor_name: str,
        rules: list[dict[str, Any]],
        tenant_id: int | None,
    ) -> str:
        """Record an action that is about to be applied, and return its id.

        It is already due, so unless ``activate`` follows the reaper takes it
        for unfinished and undoes it.
        """
        return self._tenant_query(
            """
            INSERT INTO enforcement_actions (
                tenant_id, action_id, policy_id, vendor_name, rules,
                expires_at, rollback_state
            )
            VALUES (
                %(tenant_id)s, %(action_id)s, %(policy_id)s,
                %(vendor_name)s, %(rules)s::jsonb, NOW(), 'pending'
            )
            RETURNING action_id
            """,
            {
                "tenant_id": tenant_id,
                "action_id": f"enf_{uuid.uuid4().hex[:24]}",
                "policy_id": policy_id,
                "vendor_name": vendor_name,
                "rules": json.dumps(rules, default=str),
            },
        )[0]["action_id"]

    def activate(
        self,
        action_id: str,
        *,
        rules: list[dict[str, Any]],
        apply_result: dict[str, Any],
        expires_at: datetime,
        tenant_id: int | None,
    ) -> bool:
        """Put a pending action in force. False if the reaper is undoing it."""
        return bool(
            self._tenant_query(
                """
                UPDATE enforcement_actions
                SET rollback_state = 'active', rules = %(rules)s::jsonb,
                    apply_result = %(apply_result)s::jsonb,
                    expires_at = %(expires_at)s, updated_at = NOW()
                WHERE action_id = %(action_id)s
                  AND tenant_id IS NOT DISTINCT FROM %(tenant_id)s
                  AND rollback_state = 'pending'
                  -- The reaper's claim is also pending, but later.
                  AND updated_at = created_at
                RETURNING action_id
                """,
                {
                    "action_id": action_id,
                    "tenant_id": tenant_id,
                    "rules": json.dumps(rules, default=str),
                    "apply_result": json.dumps(apply_result, default=str),
                    "expires_at": expires_at,
                },
            )
        )

    def discard(self, action_id: str, *, tenant_id: int | None) -> None:
        """Remove the record of an action that never took effect."""
        self._tenant_query(
            """
            DELETE FROM enforcement_actions
            WHERE action_id = %(action_id)s
              AND tenant_id IS NOT DISTINCT FROM %(tenant_id)s
            RETURNING action_id
            """,
            {"action_id": action_id, "tenant_id": tenant_id},
        )

    def confirm_permanent(
        self,
        action_id: str,
        *,
        tenant_id: int | None,
    ) -> dict[str, Any] | None:
        conn = self._connect()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        try:
            if tenant_id is not None:
                cur.execute(
                    "SELECT set_config('app.tenant_id', %(tenant_id)s, true)",
                    {"tenant_id": str(tenant_id)},
                )
            cur.execute(
                """
                UPDATE enforcement_actions
                SET confirmed_permanent = true,
                    expires_at = NULL,
                    rollback_state = 'confirmed',
                    updated_at = NOW()
                WHERE action_id = %(action_id)s
                  AND tenant_id IS NOT DISTINCT FROM %(tenant_id)s
                  -- One that has ended cannot be made permanent.
                  AND rollback_state = 'active' AND expires_at > NOW()
                RETURNING
                    action_id, tenant_id, policy_id, vendor_name, rules,
                    expires_at, confirmed_permanent, rollback_state
                """,
                {"action_id": action_id, "tenant_id": tenant_id},
            )
            row = cur.fetchone()
            conn.commit()
            return dict(row) if row else None
        except Exception:
            conn.rollback()
            raise
        finally:
            cur.close()
            conn.close()

    def get_active_for_entity(
        self,
        entity: str,
        *,
        tenant_id: int | None = None,
    ) -> list[dict[str, Any]]:
        """Return active enforcement actions whose rules target ``entity``.

        "Active" = not reverted and either confirmed-permanent or not yet expired.
        Entities are matched on the rule ``source_ip`` (the firewall acts on
        network identifiers). Read-only; used by the copilot's enforcement-state
        read-back, so it never mutates rows.

        Tenant scoping is enforced **explicitly in SQL** (``tenant_id IS NOT
        DISTINCT FROM`` the caller's tenant), not solely via RLS: a single host
        connects as the table owner, which bypasses row-level security, so an
        entity (a *global* IP) would otherwise expose other tenants' enforcement
        actions. ``None`` means the single-tenant NULL tenant and matches only
        NULL-tenant rows -- never "all tenants" -- so a missing tenant fails
        closed against cross-tenant disclosure rather than leaking.
        """
        conn = self._connect()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        try:
            if tenant_id is not None:
                cur.execute(
                    "SELECT set_config('app.tenant_id', %(tenant_id)s, true)",
                    {"tenant_id": str(tenant_id)},
                )
            cur.execute(
                """
                SELECT action_id, tenant_id, policy_id, vendor_name, rules,
                       expires_at, rollback_state, confirmed_permanent
                FROM enforcement_actions
                WHERE rollback_state IN ('active', 'confirmed')
                  AND tenant_id IS NOT DISTINCT FROM %(tenant_id)s
                  AND (
                      confirmed_permanent
                      OR expires_at IS NULL
                      OR expires_at > NOW()
                  )
                  AND EXISTS (
                      SELECT 1
                      FROM jsonb_array_elements(rules) AS r
                      WHERE r->>'source_ip' = %(entity)s
                  )
                ORDER BY created_at DESC
                """,
                {"entity": entity, "tenant_id": tenant_id},
            )
            return [dict(row) for row in cur.fetchall()]
        finally:
            cur.close()
            conn.close()

    def claim_expired_actions(self, *, limit: int = 100) -> list[dict[str, Any]]:
        conn = self._connect()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        try:
            cur.execute(
                """
                WITH claimed AS (
                    SELECT id
                    FROM enforcement_actions
                    WHERE confirmed_permanent = false
                      AND expires_at IS NOT NULL
                      AND expires_at < NOW()
                      AND (
                          rollback_state = 'active'
                          OR (
                              rollback_state = 'revert_failed'
                              AND next_retry_at IS NOT NULL
                              AND next_retry_at <= NOW()
                          )
                          -- Being applied or undone by a process that died.
                          OR (
                              rollback_state = 'pending'
                              AND updated_at < NOW() - INTERVAL '5 minutes'
                          )
                      )
                    ORDER BY expires_at ASC
                    LIMIT %(limit)s
                    FOR UPDATE SKIP LOCKED
                )
                UPDATE enforcement_actions AS ea
                SET rollback_state = 'pending',
                    updated_at = NOW()
                FROM claimed
                WHERE ea.id = claimed.id
                RETURNING
                    ea.action_id, ea.tenant_id, ea.policy_id,
                    ea.vendor_name, ea.rules, ea.expires_at,
                    ea.retry_count
                """,
                {"limit": limit},
            )
            rows = cur.fetchall()
            conn.commit()
            return [dict(row) for row in rows]
        except Exception:
            conn.rollback()
            raise
        finally:
            cur.close()
            conn.close()

    def claim_for_release(
        self, action_id: str, *, tenant_id: int | None
    ) -> dict[str, Any] | None:
        """Take an action for an early undo, or None if it is not in force.

        It is also made due now, so if this process dies or the undo fails the
        reaper finishes the job, even for one that had been made permanent.
        """
        rows = self._tenant_query(
            """
            UPDATE enforcement_actions
            SET rollback_state = 'pending', confirmed_permanent = false,
                expires_at = NOW(), updated_at = NOW()
            WHERE action_id = %(action_id)s
              AND tenant_id IS NOT DISTINCT FROM %(tenant_id)s
              AND rollback_state IN ('active', 'confirmed', 'revert_failed')
            RETURNING action_id, vendor_name, rules
            """,
            {"action_id": action_id, "tenant_id": tenant_id},
        )
        return rows[0] if rows else None

    def list_actions(
        self, *, tenant_id: int | None, limit: int = 100
    ) -> list[dict[str, Any]]:
        """Actions in force first, then the most recently finished."""
        return self._tenant_query(
            """
            SELECT action_id, policy_id, vendor_name, rules, created_at,
                   expires_at, confirmed_permanent, rollback_state,
                   reverted_at, revert_reason
            FROM enforcement_actions
            WHERE tenant_id IS NOT DISTINCT FROM %(tenant_id)s
            ORDER BY (rollback_state = 'reverted'), created_at DESC
            LIMIT %(limit)s
            """,
            {"tenant_id": tenant_id, "limit": max(1, min(limit, 500))},
        )

    def list_in_force(self, vendor_name: str) -> list[dict[str, Any]]:
        """Every tenant's unexpired actions for one vendor. Owner role only."""
        return self._tenant_query(
            """
            SELECT action_id, rules FROM enforcement_actions
            WHERE vendor_name = %(vendor)s
              AND rollback_state IN ('active', 'confirmed')
              AND (confirmed_permanent OR expires_at > NOW())
            """,
            {"vendor": vendor_name},
        )

    def expire_all(self) -> None:
        """Make everything due now, kept actions included. Owner role only."""
        self._tenant_query(
            """
            UPDATE enforcement_actions
            SET rollback_state = 'active', confirmed_permanent = false,
                expires_at = NOW() - INTERVAL '1 second', updated_at = NOW()
            WHERE rollback_state <> 'reverted'
            RETURNING 1
            """,
            {},
        )

    def count_in_force(self) -> int:
        rows = self._tenant_query(
            "SELECT count(*) AS n FROM enforcement_actions "
            "WHERE rollback_state <> 'reverted'",
            {},
        )
        return int(rows[0]["n"])

    def is_in_force(self, action_id: str) -> bool:
        return bool(
            self._tenant_query(
                """
                SELECT 1 FROM enforcement_actions
                WHERE action_id = %(action_id)s
                  AND rollback_state IN ('active', 'confirmed')
                """,
                {"action_id": action_id},
            )
        )

    def _tenant_query(self, sql: str, params: dict[str, Any]) -> list[dict[str, Any]]:
        conn = self._connect()
        cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)
        try:
            if params.get("tenant_id") is not None:
                cur.execute(
                    "SELECT set_config('app.tenant_id', %(tenant_id)s, true)",
                    {"tenant_id": str(params["tenant_id"])},
                )
            cur.execute(sql, params)
            rows = [dict(row) for row in cur.fetchall()]
            conn.commit()
            return rows
        except Exception:
            conn.rollback()
            raise
        finally:
            cur.close()
            conn.close()

    def mark_reverted(
        self, action_id: str, *, reason: str, tenant_id: int | None = None
    ) -> None:
        self._update_state(
            action_id,
            """
            UPDATE enforcement_actions
            SET rollback_state = 'reverted',
                reverted_at = NOW(),
                revert_reason = %(reason)s,
                updated_at = NOW()
            WHERE action_id = %(action_id)s
            """,
            {"action_id": action_id, "reason": reason},
            tenant_id,
        )

    def mark_revert_failed(
        self, action_id: str, *, reason: str, tenant_id: int | None = None
    ) -> None:
        self._update_state(
            action_id,
            """
            UPDATE enforcement_actions
            SET rollback_state = 'revert_failed',
                expires_at = LEAST(expires_at, NOW()),
                revert_reason = %(reason)s,
                retry_count = retry_count + 1,
                -- An hour at most. The exponent is what is capped, because the
                -- power itself outgrows an integer after some thirty failures.
                next_retry_at = NOW() + make_interval(
                    secs => LEAST(3600, POWER(2, LEAST(retry_count, 6)) * 60)
                ),
                updated_at = NOW()
            WHERE action_id = %(action_id)s
            """,
            {"action_id": action_id, "reason": reason},
            tenant_id,
        )

    def _update_state(
        self,
        action_id: str,
        sql: str,
        params: dict[str, Any],
        tenant_id: int | None = None,
    ) -> None:
        """The reaper connects as the owner and needs no tenant. Anyone else is
        subject to row-level security, which hides the row without one."""
        conn = self._connect()
        cur = conn.cursor()
        try:
            if tenant_id is not None:
                cur.execute(
                    "SELECT set_config('app.tenant_id', %(tenant_id)s, true)",
                    {"tenant_id": str(tenant_id)},
                )
            cur.execute(sql, params)
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            cur.close()
            conn.close()
