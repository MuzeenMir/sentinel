"""Auto-triage worker — the spine link between detection and the analyst.

Polls ``node_alerts`` for rows the copilot has not yet triaged, runs the
grounded analyst on each (deterministically prefetching THE alert so citations
are anchored), stores the cited triage in ``node_alert_triage``, and for
high/critical alerts drafts a signed reversible enforcement proposal.

Advisory-only invariant holds end to end: the worker NEVER executes
enforcement. Proposals are drafts a human confirms through the existing
policy-orchestrator ``POST /enforcement`` boundary, which alone verifies the
signature and consumes the single-use nonce.

Runs as its own compose service (llm-gateway image, command override —
reaper-style) so slow local inference can never stall the detector. Liveness
is a heartbeat file probed by the compose healthcheck, like the reaper.
"""

from __future__ import annotations

import json
import logging
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from prompts import render  # noqa: E402
from proposals import ProposalError  # noqa: E402

logger = logging.getLogger(__name__)

ALERT_COLS = (
    "id",
    "alert_id",
    "event_type",
    "severity",
    "score",
    "pid",
    "uid",
    "comm",
    "exe",
    "hostname",
    "source_event_id",
    "summary",
    "status",
    "created_at",
    "kind",
)
# All that the model is told: what is the same for every alert of a kind, since
# its answer is shown for all of them.
_EXPLAINED_COLS = (
    "id",
    "event_type",
    "severity",
    "uid",
    "comm",
    "exe",
    "hostname",
    "summary",
)

# Retry model, two failure classes:
#   'failed' — the model produced ungrounded output; retried a bounded number
#              of times (attempts < max) then left for a human to inspect.
#   'error'  — infrastructure broke (LLM down, network, bad render); retried
#              indefinitely with exponential backoff (base * 2^attempts,
#              capped) so an outage of any length never permanently abandons
#              the alerts raised during it.
# Fresh (untriaged) alerts sort before retries so erroring rows can never
# starve new detections out of the batch. Among those the worst and newest come
# first: without a GPU a backlog can take hours, and nobody waits for the oldest.
_SELECT_SQL = (
    "SELECT "
    + ", ".join(f"a.{c}" for c in ALERT_COLS)
    + " FROM node_alerts a"
    + " LEFT JOIN node_alert_triage t ON t.alert_id = a.id"
    # Not again what has been explained: a job that alerts every minute would
    # keep a CPU busy for good. The queue shows the same text for all of a kind.
    + " WHERE NOT EXISTS (SELECT 1 FROM node_alert_triage x"
    + " WHERE x.kind = a.kind AND x.grounded)"
    # Nor a kind that the model has failed at often enough.
    + " AND (SELECT COALESCE(sum(x.attempts), 0) FROM node_alert_triage x"
    + " WHERE x.kind = a.kind AND x.status = 'failed') < %s"
    + " AND (t.id IS NULL OR t.status = 'pending'"
    + " OR (t.status = 'failed' AND t.attempts < %s)"
    + " OR (t.status = 'error' AND t.updated_at <"
    + " CURRENT_TIMESTAMP - make_interval(secs =>"
    + " LEAST(%s, %s * POWER(2, t.attempts)))))"
    + " ORDER BY EXISTS (SELECT 1 FROM node_alert_triage x"
    + " WHERE x.kind = a.kind AND x.status IN ('failed', 'error')),"
    + " (a.severity <> 'critical'), a.id DESC LIMIT %s"
)

# Alerts that warrant containment and have nothing to approve yet. Not limited
# to what is about to be explained: explaining can take minutes each, and a
# burst of decoys must not keep the one that matters out of Approvals.
_UNOFFERED_SQL = (
    "SELECT "
    + ", ".join(f"a.{c}" for c in ALERT_COLS)
    + " FROM node_alerts a"
    + " LEFT JOIN node_alert_triage t ON t.alert_id = a.id"
    # What counts is a stored proposal, not a triage row, so that one which could
    # not be made is tried again. Older alerts are past approving.
    + " WHERE COALESCE(t.proposal, 'null'::jsonb) = 'null'::jsonb"
    + " AND a.severity = ANY(%s) AND NOT a.id = ANY(%s)"
    + " AND a.created_at > CURRENT_TIMESTAMP - make_interval(secs => %s)"
    + " ORDER BY (a.severity <> 'critical'), a.id DESC LIMIT 200"
)
_OFFER_SECONDS = 20.0
_OFFER_SQL = """
    INSERT INTO node_alert_triage
        (alert_id, kind, status, attempts, proposal, provider, model)
    VALUES (%s, %s, 'pending', 0, %s::jsonb, %s, %s)
    ON CONFLICT (alert_id) DO UPDATE SET proposal = EXCLUDED.proposal
    WHERE COALESCE(node_alert_triage.proposal, 'null'::jsonb) = 'null'::jsonb
"""

UPSERT_COLS = (
    "alert_id",
    "kind",
    "status",
    "grounded",
    "triage_text",
    "citations",
    "citation_provenance",
    "proposal",
    "provider",
    "model",
    "error",
)

_UPSERT_SQL = """
    INSERT INTO node_alert_triage
        (alert_id, kind, status, grounded, triage_text, citations,
         citation_provenance, proposal, provider, model, error)
    VALUES (%s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb, %s, %s, %s)
    ON CONFLICT (alert_id) DO UPDATE SET
        status = EXCLUDED.status,
        grounded = EXCLUDED.grounded,
        triage_text = EXCLUDED.triage_text,
        citations = EXCLUDED.citations,
        citation_provenance = EXCLUDED.citation_provenance,
        -- The first one stands: a retry must not offer again what was approved.
        proposal = COALESCE(NULLIF(node_alert_triage.proposal, 'null'::jsonb),
                            EXCLUDED.proposal),
        provider = EXCLUDED.provider,
        model = EXCLUDED.model,
        error = EXCLUDED.error,
        attempts = node_alert_triage.attempts + 1,
        updated_at = CURRENT_TIMESTAMP
"""

_RATIONALE_MAX = 500
_ANSWER_TOKENS = 400  # several times what the few sentences asked for take


def _inference_enabled() -> bool:
    """Mirror app.inference_enabled without importing the Flask app."""
    from provider import ProviderRouter

    if ProviderRouter.from_env().name == "local":
        base_url = (
            os.environ.get("LOCAL_LLM_BASE_URL")
            or os.environ.get("INFERENCE_BASE_URL")
            or ""
        )
        return bool(base_url.strip())
    return bool(os.environ.get("ANTHROPIC_API_KEY", "").strip())


def _default_db_connect():
    from _lib.db import connect

    return connect()


def _default_context() -> SimpleNamespace:
    """Build the copilot stack the same way app.make_copilot_context does."""
    from audit import CopilotAuditor
    from copilot import Copilot
    from cost import resolve_token_budget
    from provider import ProviderRouter
    from tools import ToolRegistry, config_from_env

    registry = ToolRegistry(
        config=config_from_env(),
        service_token=os.environ.get("INTERNAL_SERVICE_TOKEN", ""),
    )
    auditor = CopilotAuditor(
        actor="triage-worker", tenant_id=os.environ.get("DEFAULT_TENANT_ID")
    )
    copilot = Copilot(
        client=ProviderRouter.from_env().build(),
        registry=registry,
        audit_hook=auditor.hook(),
        max_total_tokens=resolve_token_budget(),
    )
    return SimpleNamespace(copilot=copilot, registry=registry, auditor=auditor)


class TriageWorker:
    def __init__(
        self,
        db_connect=None,
        context_factory=None,
        batch_size: int | None = None,
        max_attempts: int | None = None,
        retry_base: int | None = None,
        retry_cap: int | None = None,
        proposal_severities=("critical", "high"),
        proposal_ttl: int | None = None,
        inference_gate=None,
        heartbeat_path: str | None = None,
    ):
        self.db_connect = db_connect or _default_db_connect
        self.context_factory = context_factory or _default_context
        self.batch_size = batch_size or int(os.environ.get("TRIAGE_BATCH_SIZE", "1"))
        self.max_attempts = max_attempts or int(
            os.environ.get("TRIAGE_MAX_ATTEMPTS", "3")
        )
        self.retry_base = retry_base or int(
            os.environ.get("TRIAGE_RETRY_BASE_SECONDS", "30")
        )
        self.retry_cap = retry_cap or int(
            os.environ.get("TRIAGE_RETRY_CAP_SECONDS", "900")
        )
        self.proposal_severities = frozenset(proposal_severities)
        self.proposal_ttl = proposal_ttl or int(
            os.environ.get("TRIAGE_PROPOSAL_TTL_SECONDS", "900")
        )
        # How long an admin has to decide, as opposed to how long it then lasts.
        self.approval_seconds = int(os.environ.get("TRIAGE_APPROVAL_SECONDS", "86400"))
        self.inference_gate = inference_gate or _inference_enabled
        self.heartbeat_path = heartbeat_path or os.environ.get(
            "TRIAGE_HEARTBEAT_PATH", "/tmp/triage-heartbeat"
        )
        self.provider = os.environ.get("INFERENCE_PROVIDER", "anthropic")
        self.model = (
            os.environ.get("LOCAL_LLM_MODEL", "")
            if self.provider == "local"
            else os.environ.get("ANTHROPIC_MODEL", "")
        )
        self.upsert_cols = UPSERT_COLS

    @staticmethod
    def registry_only() -> SimpleNamespace:
        """What drafting a proposal needs, without building a model client."""
        from audit import CopilotAuditor
        from tools import ToolRegistry, config_from_env

        return SimpleNamespace(
            registry=ToolRegistry(config=config_from_env()),
            auditor=CopilotAuditor(
                actor="triage-worker", tenant_id=os.environ.get("DEFAULT_TENANT_ID")
            ),
        )

    # --- fetch -------------------------------------------------------------

    def fetch_untriaged(self, conn) -> list[dict]:
        with conn.cursor() as cur:
            cur.execute(
                _SELECT_SQL,
                (
                    self.max_attempts,
                    self.max_attempts,
                    self.retry_cap,
                    self.retry_base,
                    self.batch_size,
                ),
            )
            rows = cur.fetchall()
        return [dict(zip(ALERT_COLS, row)) for row in rows]

    # --- triage ------------------------------------------------------------

    @staticmethod
    def _alert_json(alert: dict) -> dict:
        """What the model is told, as plain values that render and hash alike."""
        return {name: alert.get(name) for name in _EXPLAINED_COLS}

    def triage_alert(self, ctx, alert: dict) -> dict:
        record_id = f"node_alert:{alert['id']}"
        prefetched = [
            {
                "tool": "get_node_alerts",
                "ok": True,
                "result": {"alerts": [self._alert_json(alert)]},
                "record_ids": [record_id],
            }
        ]
        result = ctx.copilot.run(
            system=render("triage_system"),
            user_message=render(
                "triage",
                record_id=record_id,
                severity=alert.get("severity") or "unknown",
                comm=alert.get("comm") or "unknown",
                exe=alert.get("exe") or "unknown",
                hostname=alert.get("hostname") or "unknown",
                summary=alert.get("summary") or "n/a",
            ),
            prefetched=prefetched,
            use_tools=False,
            max_tokens=_ANSWER_TOKENS,
        )
        if not result.grounded:
            return {
                "status": "failed",
                "grounded": False,
                "text": result.text,
                "citations": result.record_ids,
                "provenance": {},
                "error": f"ungrounded triage: {result.reason}",
            }

        return {
            "status": "triaged",
            "grounded": True,
            "text": result.text,
            "citations": result.record_ids,
            "provenance": result.citation_provenance,
            "error": None,
        }

    @staticmethod
    def unexplained(_ctx, alert: dict) -> dict:
        """Triage without a model: the detector's own summary has to do."""
        return {
            "status": "triaged",
            "grounded": False,
            "text": None,
            "citations": [f"node_alert:{alert['id']}"],
            "provenance": {},
            "error": None,
        }

    def offer(self, conn, ctx) -> int:
        """Give every alert that warrants it something to approve, now.

        Built from the alert alone, before any model is asked and whatever it
        later answers. An attacker influences what the model reads and how long
        it takes, so neither may decide whether an admin gets to act.
        """
        offered, failed = 0, []
        deadline = time.monotonic() + _OFFER_SECONDS  # the rest next cycle
        while time.monotonic() < deadline and (alerts := self._unoffered(conn, failed)):
            self._heartbeat()
            for alert in alerts:
                if self._offer_one(conn, ctx, alert):
                    offered += 1
                else:
                    failed.append(alert["id"])  # tried again next cycle
        return offered

    def _unoffered(self, conn, skip: list[int]) -> list[dict]:
        with conn.cursor() as cur:
            cur.execute(
                _UNOFFERED_SQL,
                (list(self.proposal_severities), skip, self.approval_seconds),
            )
            return [dict(zip(ALERT_COLS, row)) for row in cur.fetchall()]

    def _offer_one(self, conn, ctx, alert: dict) -> bool:
        summary = f"{alert.get('comm') or 'process'}: {alert.get('summary') or ''}"
        try:
            proposal, problem = self._draft_proposal(ctx, alert, summary)
            if proposal is None:
                raise RuntimeError(problem)
            with conn.cursor() as cur:
                cur.execute(
                    _OFFER_SQL,
                    (
                        alert["id"],
                        alert["kind"],
                        json.dumps(proposal),
                        self.provider,
                        self.model,
                    ),
                )
            conn.commit()
            return True
        except Exception as exc:  # noqa: BLE001 - one bad alert must not hide the rest
            conn.rollback()
            logger.error("No proposal for alert %s: %r", alert["id"], exc)
            return False

    def _draft_proposal(self, ctx, alert: dict, summary: str):
        """Draft (never execute) a signed reversible action for human review."""
        rationale = summary[:_RATIONALE_MAX]
        try:
            draft = ctx.registry.execute(
                "propose_reversible_action",
                {
                    # Always the process that raised the alert. An address on
                    # its command line was chosen by whoever ran it, and could
                    # just as well be this network's DNS server.
                    "entity_id": f"alert-{alert['id']}",
                    "action_type": "freeze",
                    "ttl_seconds": self.proposal_ttl,
                    "approval_seconds": self.approval_seconds,
                    "rationale": rationale,
                },
            )
        except ProposalError as exc:
            logger.warning("Proposal signing unavailable: %s", exc)
            return None, str(exc)
        proposal = draft["result"]
        auditor = getattr(ctx, "auditor", None)
        if auditor is not None:
            auditor.log_proposal(proposal)
        return proposal, None

    # --- persist -----------------------------------------------------------

    def record(self, conn, alert: dict, outcome: dict) -> None:
        with conn.cursor() as cur:
            cur.execute(
                _UPSERT_SQL,
                (
                    alert["id"],
                    alert["kind"],
                    outcome["status"],
                    outcome["grounded"],
                    outcome["text"],
                    json.dumps(outcome["citations"]),
                    json.dumps(outcome["provenance"]),
                    json.dumps(outcome["proposal"]),
                    self.provider,
                    self.model,
                    outcome["error"],
                ),
            )
        conn.commit()

    # --- loop --------------------------------------------------------------

    def poll_once(self, conn) -> int:
        offers = self.registry_only()
        self.offer(conn, offers)
        alerts = self.fetch_untriaged(conn)
        if not alerts:
            return 0
        explain = self.inference_gate()
        ctx = self.context_factory() if explain else offers
        triaged = 0
        for alert in alerts:
            started = time.monotonic()
            try:
                triage = self.triage_alert if explain else self.unexplained
                outcome = triage(ctx, alert)
            except Exception as exc:  # noqa: BLE001 - one bad alert must not stall the batch
                logger.warning("Triage failed for alert %s: %r", alert.get("id"), exc)
                outcome = {
                    "status": "error",
                    "grounded": False,
                    "text": None,
                    "citations": [],
                    "provenance": {},
                    "error": str(exc),
                }
            outcome["proposal"] = None  # already offered; the stored one stands
            self.record(conn, alert, outcome)
            self.offer(conn, offers)  # for alerts raised while the model was busy
            # Beat inside the batch: one slow local-inference call must not
            # push the heartbeat past the healthcheck's stale threshold.
            self._heartbeat()
            if explain:
                logger.info(
                    "alert %s: %s after %.0fs%s",
                    alert["id"],
                    "explained" if outcome["grounded"] else "NOT explained",
                    time.monotonic() - started,
                    f" ({outcome['error']})" if outcome["error"] else "",
                )
            if outcome["status"] == "triaged":
                triaged += 1
        return triaged

    def _heartbeat(self) -> None:
        Path(self.heartbeat_path).touch()

    def cycle(self) -> int:
        """One poll cycle. Always heartbeats — a config-idle or DB-down worker
        is alive, not unhealthy; the alert backlog metric covers the rest."""
        count = 0
        conn = None
        try:
            conn = self.db_connect()
            count = self.poll_once(conn)
        except Exception as exc:  # noqa: BLE001 - transient DB/LLM outage
            logger.warning("Triage cycle failed: %r", exc)
        finally:
            if conn is not None:
                conn.close()
        self._heartbeat()
        return count

    def run(self, interval_seconds: int | None = None) -> None:
        interval = interval_seconds or int(os.environ.get("TRIAGE_POLL_SECONDS", "10"))
        logger.info(
            "Triage worker starting: provider=%s batch=%s interval=%ss",
            self.provider,
            self.batch_size,
            interval,
        )
        while True:
            if not self.cycle():
                time.sleep(interval)


if __name__ == "__main__":
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )
    TriageWorker().run()
