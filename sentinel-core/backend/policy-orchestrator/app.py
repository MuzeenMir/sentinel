"""
SENTINEL Policy Orchestrator Service

Translates AI/DRL policy decisions into vendor-specific firewall rules.
Supports multiple firewall vendors and provides policy validation,
conflict detection, and rollback capabilities.
"""

import hmac
import ipaddress
import os
import sys
import logging
from datetime import datetime, timedelta, timezone
from flask import Flask, request, jsonify, g
from flask_cors import CORS
import redis

from policies.policy_engine import PolicyEngine
from policies.rule_generator import RuleGenerator
from vendors.vendor_factory import VendorFactory
from validation.policy_validator import PolicyValidator

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from auth_middleware import require_auth, require_role  # noqa: E402
from tenant_middleware import get_tenant_id, require_tenant  # noqa: E402
from audit_logger import audit_log, AuditCategory  # noqa: E402
from observability import configure_logging  # noqa: E402
from metrics import init_metrics, POLICIES_APPLIED  # noqa: E402
from _lib import responder_wire  # noqa: E402
from _lib.net import bind_host  # noqa: E402
from _lib.proposal_sig import NonceGuard, ProposalError, ProposalSigner  # noqa: E402
from containment import (  # noqa: E402
    Containment,
    ContainmentError,
    EvidenceStore,
    clamp_ttl,
    describe,
    state_of,
)
from enforcement_actions import EnforcementActionStore, _connect_pg  # noqa: E402
from proposal_approval import verify_approved_proposal  # noqa: E402

# Initialize Flask app
app = Flask(__name__)
CORS(app)
configure_logging(service_name="policy-orchestrator")
init_metrics(app, service_name="policy-orchestrator")

# Configuration
app.config["REDIS_URL"] = os.environ.get("REDIS_URL", "redis://localhost:6379")
app.config["POLICY_TTL"] = int(os.environ.get("POLICY_TTL", "3600"))  # 1 hour default
app.config["MAX_RULES_PER_POLICY"] = int(os.environ.get("MAX_RULES_PER_POLICY", "1000"))
app.config["SANDBOX_ENABLED"] = (
    os.environ.get("SANDBOX_ENABLED", "true").lower() == "true"
)
app.config["AUTO_ROLLBACK_THRESHOLD"] = float(
    os.environ.get("AUTO_ROLLBACK_THRESHOLD", "0.05")
)
app.config["USE_V2_REVERSIBLE_ENFORCEMENT"] = (
    os.environ.get("USE_V2_REVERSIBLE_ENFORCEMENT", "false").lower() == "true"
)
app.config["ENFORCEMENT_DEFAULT_TTL_SECONDS"] = int(
    os.environ.get("ENFORCEMENT_DEFAULT_TTL_SECONDS", "900")
)
# A self-protecting node has a single firewall adapter; copilot proposals are
# enforced through it. Configurable so the same path serves other deploy shapes.
app.config["ENFORCEMENT_DEFAULT_VENDOR"] = os.environ.get(
    "ENFORCEMENT_DEFAULT_VENDOR", "iptables"
)

# Initialize Redis
redis_client = redis.from_url(app.config["REDIS_URL"], decode_responses=True)

logger = logging.getLogger(__name__)

# The copilot (llm-gateway) reads enforcement state with the internal service
# token, the same header ai-engine / api-gateway accept -- not a JWT.
SERVICE_TOKEN_HEADER = "X-Internal-Service-Token"


def _verify_service_token() -> bool:
    """True when the caller presents the valid internal service token.

    Fail closed when unconfigured (T-013): an empty expected token never matches,
    so a missing secret denies rather than admits every caller.
    """
    expected = os.environ.get("INTERNAL_SERVICE_TOKEN", "")
    if not expected:
        return False
    return hmac.compare_digest(request.headers.get(SERVICE_TOKEN_HEADER, ""), expected)


def _safe_log(value):
    """Neutralize CR/LF in a value before logging it (anti log-forging).

    Proposal fields (entity_id, proposal_id) are attacker/LLM-influenced, so
    strip newlines to stop a crafted value from forging extra log lines.
    """
    return str(value).replace("\r", " ").replace("\n", " ")


# Initialize components
policy_engine = PolicyEngine(redis_client)
rule_generator = RuleGenerator()
vendor_factory = VendorFactory()
policy_validator = PolicyValidator()
enforcement_store = EnforcementActionStore.from_env()
evidence_store = EvidenceStore(_connect_pg)


def _containment() -> Containment:
    return Containment(enforcement_store, vendor_factory, audit_log)


def _enforcement_ttl_seconds(data):
    raw = (
        data.get("enforcement_ttl_seconds")
        or data.get("ttl_seconds")
        or app.config["ENFORCEMENT_DEFAULT_TTL_SECONDS"]
    )
    return max(1, int(raw))


def _record_reversible_enforcement(policy, vendor_name, rules, apply_result, data):
    if not app.config["USE_V2_REVERSIBLE_ENFORCEMENT"]:
        return None

    expires_at = datetime.now(timezone.utc) + timedelta(
        seconds=_enforcement_ttl_seconds(data)
    )
    record = enforcement_store.create_active_record(
        policy_id=policy["id"],
        vendor_name=vendor_name,
        rules=rules,
        apply_result=apply_result,
        expires_at=expires_at,
        tenant_id=get_tenant_id(),
    )
    audit_log(
        AuditCategory.POLICY,
        "enforcement_applied",
        tenant_id=get_tenant_id(),
        detail={
            "action_id": record["action_id"],
            "policy_id": policy["id"],
            "vendor": vendor_name,
            "expires_at": expires_at.isoformat(),
            "rollback_state": "active",
        },
    )
    return record


# How a copilot's advisory action_type maps to a concrete firewall action.
# On a single self-protecting host, "quarantine" == cut the entity off the box,
# which the firewall expresses as a full DENY.
_PROPOSAL_ACTION_MAP = {
    "block": "DENY",
    "quarantine": "DENY",
    "rate_limit": "RATE_LIMIT",
}


def _rules_from_proposal(proposal):
    """Translate a verified proposal into canonical firewall rules.

    A proposal is entity-centric (``entity_id`` + ``action_type``); the firewall
    adapter acts on network identifiers, so ``entity_id`` must be an IP/CIDR.
    Raises ``ValueError`` if the action_type is unsupported or the entity is not
    an enforceable network identifier (the caller turns that into a 4xx and
    enforces nothing). The exception is ``freeze``, whose entity is the alert
    that names the process.
    """
    if proposal.get("action_type") == "freeze":
        return [evidence_store.alert_process(proposal.get("entity_id"))]
    action = _PROPOSAL_ACTION_MAP.get(proposal.get("action_type"))
    if action is None:
        raise ValueError(f"unsupported action_type: {proposal.get('action_type')!r}")
    return rule_generator.generate(
        {
            "name": f"copilot-{proposal.get('proposal_id', 'proposal')}",
            "action": action,
            "source": {"ip": proposal.get("entity_id")},
        }
    )


def _enforcement_state_view(entity, rows):
    """Summarise active enforcement rows for an entity into a copilot read-back.

    A single host has no distinct quarantine zone, so block/quarantine both apply
    a DENY (-> "blocked"); RATE_LIMIT -> "rate_limited". A full block dominates a
    rate-limit when both are present.
    """
    now = datetime.now(timezone.utc)
    actions = []
    state = "none"
    for row in rows:
        rule_actions = {
            str(r.get("action", "")).upper() for r in (row.get("rules") or [])
        }
        action_state = "rate_limited" if rule_actions == {"RATE_LIMIT"} else "blocked"
        if action_state == "blocked" or state == "none":
            state = action_state
        expires_at = row.get("expires_at")
        ttl_remaining = (
            max(0, int((expires_at - now).total_seconds()))
            if expires_at is not None
            else None
        )
        actions.append(
            {
                "action_id": row.get("action_id"),
                "policy_id": row.get("policy_id"),
                "vendor": row.get("vendor_name"),
                "rollback_state": row.get("rollback_state"),
                "confirmed_permanent": row.get("confirmed_permanent"),
                "expires_at": expires_at.isoformat() if expires_at else None,
                "ttl_seconds_remaining": ttl_remaining,
                "state": action_state,
            }
        )
    return {
        "entity": entity,
        "state": state,
        "active": bool(actions),
        "actions": actions,
    }


@app.route("/health", methods=["GET"])
def health_check():
    """Health check endpoint."""
    return jsonify(
        {
            "status": "healthy",
            "timestamp": datetime.utcnow().isoformat(),
            "components": {
                "policy_engine": policy_engine.is_ready(),
                "validator": policy_validator.is_ready(),
                "vendors": vendor_factory.get_available_vendors(),
            },
        }
    ), 200


@app.route("/api/v1/policies", methods=["GET"])
@require_auth
@require_tenant
def get_policies():
    """Get all active policies."""
    try:
        policies = policy_engine.get_all_policies()
        return jsonify({"policies": policies, "total": len(policies)}), 200
    except Exception as e:
        logger.error(f"Get policies error: {e}")
        return jsonify({"error": "Failed to retrieve policies"}), 500


@app.route("/api/v1/policies/<policy_id>", methods=["GET"])
@require_auth
@require_tenant
def get_policy(policy_id):
    """Get specific policy details."""
    try:
        policy = policy_engine.get_policy(policy_id)
        if not policy:
            return jsonify({"error": "Policy not found"}), 404
        return jsonify(policy), 200
    except Exception as e:
        logger.error(f"Get policy error: {e}")
        return jsonify({"error": "Failed to retrieve policy"}), 500


@app.route("/api/v1/policies", methods=["POST"])
@require_auth
@require_role("admin")
def create_policy():
    """
    Create a new firewall policy.

    Request body:
    {
        "name": "Block suspicious IPs",
        "description": "Block traffic from detected malicious sources",
        "action": "DENY",
        "source": {"ip": "192.168.1.100", "cidr": "/32"},
        "destination": {"port": 22},
        "protocol": "TCP",
        "priority": 100,
        "duration": 3600,  # seconds, optional
        "vendors": ["iptables", "aws_security_group"]
    }
    """
    try:
        data = request.get_json()

        if not data:
            return jsonify({"error": "Request body required"}), 400

        # Validate required fields
        required = ["name", "action"]
        for field in required:
            if field not in data:
                return jsonify({"error": f"Missing required field: {field}"}), 400

        # Generate rules from policy
        rules = rule_generator.generate(data)

        # Validate policy
        validation_result = policy_validator.validate(rules)
        if not validation_result["valid"]:
            return jsonify(
                {
                    "error": "Policy validation failed",
                    "issues": validation_result["issues"],
                }
            ), 400

        # Check for conflicts
        conflicts = policy_engine.check_conflicts(rules)
        if conflicts and not data.get("force", False):
            return jsonify(
                {
                    "error": "Policy conflicts detected",
                    "conflicts": conflicts,
                    "hint": "Use force=true to override",
                }
            ), 409

        # Audit BEFORE policy persistence and vendor side effects (T-031
        # audit-then-act ordering). If audit fails the policy is never created
        # and no firewall rule is pushed downstream.
        audit_log(
            AuditCategory.POLICY,
            "policy_created",
            detail={"name": data.get("name"), "action": data.get("action")},
        )

        # Create policy
        policy = policy_engine.create_policy(data, rules)

        # Apply to vendors if specified
        vendors = data.get("vendors", [])
        if vendors:
            apply_results = []
            for vendor_name in vendors:
                try:
                    vendor = vendor_factory.get_vendor(vendor_name)
                    if vendor:
                        result = vendor.apply_rules(rules)
                        result_entry = {
                            "vendor": vendor_name,
                            "success": result["success"],
                            "message": result.get("message"),
                        }
                        if result.get("success"):
                            record = _record_reversible_enforcement(
                                policy,
                                vendor_name,
                                rules,
                                result,
                                data,
                            )
                            if record:
                                result_entry["enforcement_action_id"] = record[
                                    "action_id"
                                ]
                                result_entry["expires_at"] = record[
                                    "expires_at"
                                ].isoformat()
                        apply_results.append(result_entry)
                except Exception as e:
                    apply_results.append(
                        {"vendor": vendor_name, "success": False, "message": str(e)}
                    )

            policy["apply_results"] = apply_results

        POLICIES_APPLIED.labels(action=data.get("action", "unknown")).inc()
        return jsonify(
            {"message": "Policy created successfully", "policy": policy}
        ), 201

    except Exception as e:
        logger.error(f"Create policy error: {e}")
        return jsonify({"error": "Failed to create policy"}), 500


# Everything the rule generator reads.
_RULE_FIELDS = ("action", "source", "destination", "protocol", "priority", "direction")


def _audit_policy_change(event, policy_id, policy):
    """Recorded before the change, so none can happen without a record."""
    audit_log(
        AuditCategory.POLICY,
        event,
        tenant_id=get_tenant_id(),
        detail={
            "policy_id": policy_id,
            "name": policy.get("name"),
            "action": policy.get("action"),
            "actor": (getattr(g, "current_user", {}) or {}).get("username"),
        },
    )


@app.route("/api/v1/policies/<policy_id>", methods=["PUT"])
@require_auth
@require_role("admin")
def update_policy(policy_id):
    """Update an existing policy."""
    try:
        data = request.get_json()

        existing = policy_engine.get_policy(policy_id)
        if not existing:
            return jsonify({"error": "Policy not found"}), 404

        # Merge with existing
        updated_data = {**existing, **data, "id": policy_id}

        # Regenerate rules
        rules = rule_generator.generate(updated_data)

        # Validate
        validation_result = policy_validator.validate(rules)
        if not validation_result["valid"]:
            return jsonify(
                {
                    "error": "Policy validation failed",
                    "issues": validation_result["issues"],
                }
            ), 400

        # Only the stored policy changes here. What a firewall was given stays
        # there, and could no longer be found to remove it.
        applied_to = existing.get("vendors")
        if applied_to:
            if any(
                field in data and data[field] != existing.get(field)
                for field in _RULE_FIELDS
            ):
                return jsonify(
                    {
                        "error": "This policy is applied to "
                        + ", ".join(applied_to)
                        + ". Delete it and create a new one to change what it does."
                    }
                ), 409
            rules = existing["rules"]  # by whose ids they are removed again

        _audit_policy_change("policy_updated", policy_id, updated_data)
        policy = policy_engine.update_policy(policy_id, updated_data, rules)

        return jsonify(
            {"message": "Policy updated successfully", "policy": policy}
        ), 200

    except Exception as e:
        logger.error(f"Update policy error: {e}")
        return jsonify({"error": "Failed to update policy"}), 500


@app.route("/api/v1/policies/<policy_id>", methods=["DELETE"])
@require_auth
@require_role("admin")
def delete_policy(policy_id):
    """Delete a policy."""
    try:
        existing = policy_engine.get_policy(policy_id)
        if not existing:
            return jsonify({"error": "Policy not found"}), 404

        _audit_policy_change("policy_deleted", policy_id, existing)

        # Remove from vendors
        failed = []
        for vendor_name in existing.get("vendors", []):
            try:
                vendor = vendor_factory.get_vendor(vendor_name)
                if vendor and not vendor.remove_rules(existing.get("rules", [])).get(
                    "success"
                ):
                    failed.append(vendor_name)
            except Exception:
                logger.exception("removing rules from %s failed", vendor_name)
                failed.append(vendor_name)
        if failed:
            # Forgetting the policy now would leave its rules in force for good.
            return jsonify(
                {
                    "error": "The policy was kept because its rules could not be "
                    "removed from " + ", ".join(failed) + ". Try again."
                }
            ), 502

        # Delete policy
        policy_engine.delete_policy(policy_id)

        return jsonify({"message": "Policy deleted successfully"}), 200

    except Exception as e:
        logger.error(f"Delete policy error: {e}")
        return jsonify({"error": "Failed to delete policy"}), 500


@app.route("/api/v1/policies/apply", methods=["POST"])
@require_auth
@require_role("admin")
def apply_drl_decision():
    """
    Apply a DRL policy decision.

    Request body:
    {
        "decision_id": "drl_12345",
        "action": "DENY",
        "target": {
            "source_ip": "192.168.1.100",
            "source_cidr": "/32",
            "dest_port": 22,
            "protocol": "TCP"
        },
        "duration": 3600,
        "confidence": 0.95,
        "threat_type": "brute_force",
        "vendors": ["iptables"]
    }
    """
    try:
        data = request.get_json()

        if not data or "action" not in data or "target" not in data:
            return jsonify({"error": "action and target are required"}), 400

        # Shadow-mode guard: refuse to enforce decisions explicitly tagged shadow=true
        # by the DRL engine. Caller must promote out of shadow before enforcement.
        if data.get("shadow") is True or data.get("enforce") is False:
            logger.info(
                "Refusing to enforce shadow DRL decision %s (action=%s)",
                data.get("decision_id"),
                data["action"],
            )
            return jsonify(
                {
                    "message": "shadow decision logged, not enforced",
                    "shadow": True,
                    "decision_id": data.get("decision_id"),
                    "action": data["action"],
                }
            ), 202

        # Convert DRL decision to policy
        policy_data = {
            "name": f"DRL Decision {data.get('decision_id', 'unknown')}",
            "description": f"Auto-generated from DRL decision for {data.get('threat_type', 'unknown')}",
            "action": data["action"],
            "source": {
                "ip": data["target"].get("source_ip"),
                "cidr": data["target"].get("source_cidr"),
            },
            "destination": {"port": data["target"].get("dest_port")},
            "protocol": data["target"].get("protocol", "any"),
            "priority": 50,  # High priority for automated decisions
            "duration": data.get("duration", 3600),
            "vendors": data.get("vendors", []),
            "metadata": {
                "drl_decision_id": data.get("decision_id"),
                "confidence": data.get("confidence"),
                "threat_type": data.get("threat_type"),
                "automated": True,
            },
        }

        # Generate and validate rules
        rules = rule_generator.generate(policy_data)

        validation_result = policy_validator.validate(rules)
        if not validation_result["valid"]:
            return jsonify(
                {
                    "error": "DRL decision validation failed",
                    "issues": validation_result["issues"],
                }
            ), 400

        # Apply in sandbox mode first if enabled
        if app.config["SANDBOX_ENABLED"]:
            sandbox_result = policy_engine.test_in_sandbox(rules)
            if not sandbox_result["success"]:
                return jsonify(
                    {"error": "Sandbox test failed", "details": sandbox_result}
                ), 400

        # Create and apply policy
        policy = policy_engine.create_policy(policy_data, rules)

        # Apply to vendors
        apply_results = []
        for vendor_name in data.get("vendors", []):
            vendor = vendor_factory.get_vendor(vendor_name)
            if vendor:
                result = vendor.apply_rules(rules)
                result_entry = {
                    "vendor": vendor_name,
                    "success": result["success"],
                    "rules_applied": len(rules),
                }
                if result.get("success"):
                    record = _record_reversible_enforcement(
                        policy,
                        vendor_name,
                        rules,
                        result,
                        data,
                    )
                    if record:
                        result_entry["enforcement_action_id"] = record["action_id"]
                        result_entry["expires_at"] = record["expires_at"].isoformat()
                apply_results.append(result_entry)

        return jsonify(
            {
                "message": "DRL decision applied successfully",
                "policy_id": policy["id"],
                "rules_generated": len(rules),
                "apply_results": apply_results,
            }
        ), 201

    except Exception as e:
        logger.error(f"Apply DRL decision error: {e}")
        return jsonify({"error": "Failed to apply DRL decision"}), 500


@app.route("/api/v1/policies/<policy_id>/rollback", methods=["POST"])
@require_auth
@require_role("admin")
def rollback_policy(policy_id):
    """Rollback a policy to previous version."""
    try:
        result = policy_engine.rollback_policy(policy_id)

        if not result["success"]:
            return jsonify(
                {"error": "Rollback failed", "message": result.get("message")}
            ), 400

        return jsonify(
            {
                "message": "Policy rolled back successfully",
                "previous_version": result.get("previous_version"),
                "current_version": result.get("current_version"),
            }
        ), 200

    except Exception as e:
        logger.error(f"Rollback error: {e}")
        return jsonify({"error": "Failed to rollback policy"}), 500


@app.route("/api/v1/enforcement-actions/<action_id>/confirm", methods=["POST"])
@require_role("admin")
@require_tenant
def confirm_enforcement_action(action_id):
    """Confirm a TTL-bound enforcement action as permanent."""
    tenant_id = get_tenant_id()
    detail = {
        "action_id": action_id,
        "approver": (getattr(g, "current_user", {}) or {}).get("username"),
    }
    try:
        audit_log(
            AuditCategory.POLICY,
            "enforcement_confirm_authorized",
            tenant_id=tenant_id,
            detail=detail,
        )
        record = enforcement_store.confirm_permanent(action_id, tenant_id=tenant_id)
        if not record:
            return jsonify({"error": "Enforcement action not found"}), 404
        try:
            audit_log(
                AuditCategory.POLICY,
                "enforcement_confirmed",
                tenant_id=tenant_id,
                detail={
                    **detail,
                    "rollback_state": "confirmed",
                    "confirmed_permanent": True,
                },
            )
        except Exception:
            # It is permanent now. Reporting a failure would hide that, and who
            # authorised it is on record.
            logger.exception("could not audit that an action was made permanent")

        return jsonify(
            {
                "message": "Enforcement action confirmed permanent",
                "enforcement_action": record,
            }
        ), 200

    except Exception as e:
        logger.error(f"Confirm enforcement action error: {e}")
        return jsonify({"error": "Failed to confirm enforcement action"}), 500


@app.route("/enforcement", methods=["POST"])
@require_role("admin")
@require_tenant
def enforce_proposal():
    """Enforce a copilot proposal after verified HUMAN approval.

    This is the ONLY path from an advisory, signed proposal to a live firewall
    action, and where the project's #1 hard constraint lives in code: no LLM
    output reaches an adapter; an authenticated human admin approves; the
    proposal is cryptographically verified (authentic, unexpired, single-use);
    and the resulting action is TTL-bound and auto-reverted by the reaper.

    The approver is the AUTHENTICATED admin identity, never a body field -- the
    copilot has no admin session, so it cannot self-approve. Every verification
    failure (forgery, replay, expiry, missing human) fails closed: no rule is
    applied and no record is created. This route is intentionally always
    reversible (it records regardless of USE_V2_REVERSIBLE_ENFORCEMENT) because a
    proposal that advertises a TTL must actually be revertible.

    Request body: ``{"proposal": {<signed proposal from the copilot>}}``
    """
    try:
        data = request.get_json(silent=True) or {}
        proposal = data.get("proposal")
        if not isinstance(proposal, dict):
            return jsonify({"error": "proposal object required"}), 400

        approver = (getattr(g, "current_user", {}) or {}).get("username")
        if not approver:
            return jsonify({"error": "authenticated approver required"}), 403

        # Nothing in it is acted on, or even looked up, until it is authentic
        # and unexpired.
        ProposalSigner().verify(proposal)

        # Verified -> translate to firewall rules. A proposal
        # that can't be expressed as a network rule fails closed (not silently
        # mis-enforced).
        try:
            rules = _rules_from_proposal(proposal)
        except (ValueError, ContainmentError) as exc:
            logger.warning("Approved proposal is not enforceable: %s", _safe_log(exc))
            return jsonify(
                {"error": "proposal is not enforceable", "enforced": False}
            ), 422

        detail = {
            "proposal_id": proposal["proposal_id"],
            "entity_id": proposal.get("entity_id"),
            "action_type": proposal.get("action_type"),
            "source": "copilot_proposal",
        }
        action = _containment().apply(
            rules=rules,
            vendor_name=app.config["ENFORCEMENT_DEFAULT_VENDOR"],
            reference=proposal["proposal_id"],
            ttl_seconds=_enforcement_ttl_seconds(proposal),
            approver=approver,
            tenant_id=get_tenant_id(),
            detail=detail,
            # The full check, single use included. Raises before any
            # enforcement; ApprovalError subclasses ProposalError.
            spend_approval=lambda: verify_approved_proposal(
                proposal,
                approver=approver,
                nonce_guard=NonceGuard(redis_client),
            ),
        )
        return jsonify(
            {
                "message": "Proposal enforced (reversible, TTL-bound)",
                "enforcement_action": {
                    **action,
                    "proposal_id": proposal["proposal_id"],
                    "entity_id": proposal.get("entity_id"),
                    "action_type": proposal.get("action_type"),
                },
            }
        ), 201

    except ProposalError as exc:
        logger.warning("Refusing enforcement: %s", _safe_log(exc))
        # Generic client message: don't leak which check failed (avoids an
        # oracle) or raw exception text. Details are in the server log above.
        return jsonify(
            {"error": "proposal verification failed", "enforced": False}
        ), 403
    except ContainmentError as exc:
        return jsonify({"error": exc.message, "enforced": False}), exc.status
    except Exception as exc:
        logger.error("Enforce proposal error: %s", exc)
        return jsonify({"error": "Failed to enforce proposal"}), 500


# --- containment: what is in force, and direct action on evidence -------------


@app.route("/api/v1/containment", methods=["GET"])
@require_role("admin", "operator", "security_analyst")
@require_tenant
def list_containment():
    """Actions in force, then recent ones, and whether this host can be reached."""
    try:
        rows = enforcement_store.list_actions(tenant_id=get_tenant_id())
    except Exception as exc:
        logger.error("List containment error: %s", exc)
        return jsonify({"error": "Failed to read containment"}), 500
    vendor = vendor_factory.get_vendor(app.config["ENFORCEMENT_DEFAULT_VENDOR"])
    status = vendor.get_status() if vendor else {}
    return jsonify(
        {
            "target": {
                "name": app.config["ENFORCEMENT_DEFAULT_VENDOR"],
                "available": bool(status.get("available")),
                "dry_run": status.get("enforce_mode") is False,
            },
            "actions": [
                {
                    "action_id": row["action_id"],
                    "state": state_of(row),
                    "permanent": row["confirmed_permanent"],
                    "created_at": row["created_at"].isoformat(),
                    "expires_at": row["expires_at"].isoformat()
                    if row["expires_at"]
                    else None,
                    "ended_at": row["reverted_at"].isoformat()
                    if row["reverted_at"]
                    else None,
                    "reason": row["revert_reason"],
                    **describe(row["rules"]),
                }
                for row in rows
            ],
        }
    ), 200


@app.route("/api/v1/containment/process", methods=["POST"])
@require_role("admin")
@require_tenant
def freeze_chain_process():
    """Freeze a process that an attack chain points at.

    The body names a chain and a process within it, not a pid, so this can only
    reach processes Sentinel holds evidence about. No model output is involved:
    chains are computed, and the approver is the signed-in admin.
    """
    data = request.get_json(silent=True) or {}
    approver = (getattr(g, "current_user", {}) or {}).get("username")
    if not approver:
        return jsonify({"error": "authenticated approver required"}), 403
    chain_id, node_id = str(data.get("chain_id", "")), str(data.get("node_id", ""))
    try:
        rule = evidence_store.chain_process(chain_id, node_id)
        action = _containment().apply(
            rules=[rule],
            vendor_name="host",
            reference=f"chain:{chain_id}",
            ttl_seconds=clamp_ttl(
                data.get("ttl_seconds"), app.config["ENFORCEMENT_DEFAULT_TTL_SECONDS"]
            ),
            approver=approver,
            tenant_id=get_tenant_id(),
            detail={
                "action_type": "freeze",
                "source": "attack_chain",
                "chain_id": chain_id,
                "process": rule["name"],
                "pid": rule["pid"],
            },
        )
    except ContainmentError as exc:
        return jsonify({"error": exc.message}), exc.status
    except Exception as exc:
        logger.error("Freeze error: %s", exc)
        return jsonify({"error": "Failed to freeze the process"}), 500
    return jsonify({"enforcement_action": action}), 201


def _block_rules(given):
    """The network that an admin named, and the rules that block it."""
    try:
        address = str(given or "").strip()
        if "%" in address:
            raise ValueError("a scope means nothing in a block")
        network = ipaddress.ip_network(address)
    except ValueError:
        raise ContainmentError(
            "Not an IP address, or not the first address of its network", 400
        ) from None
    return network, rule_generator.generate(
        {
            "name": "manual-block",
            "action": "DENY",
            "source": {
                "ip": str(network.network_address),
                "cidr": f"/{network.prefixlen}",
            },
        }
    )


@app.route("/api/v1/containment/preview", methods=["POST"])
@require_role("admin")
@require_tenant
def preview_containment():
    """What an action would affect at this moment, for whoever is about to approve it.

    The body is what the action itself would be asked with: a ``proposal``, a
    ``chain_id`` with a ``node_id``, or an ``address``. So this cannot look at any
    process that could not be frozen through the same evidence. Changes nothing,
    and does not use up the approval.
    """
    data = request.get_json(silent=True) or {}
    try:
        if "proposal" in data:
            if not isinstance(data["proposal"], dict):
                return jsonify({"error": "proposal object required"}), 400
            ProposalSigner().verify(data["proposal"])
            rules = _rules_from_proposal(data["proposal"])
        elif "chain_id" in data:
            rules = [
                evidence_store.chain_process(
                    str(data["chain_id"]), str(data.get("node_id", ""))
                )
            ]
        else:
            _, rules = _block_rules(data.get("address"))
        vendor = vendor_factory.get_vendor(app.config["ENFORCEMENT_DEFAULT_VENDOR"])
        if "chain_id" in data:
            vendor = vendor_factory.get_vendor("host")
        if not hasattr(vendor, "reach"):
            return jsonify({"error": "This target cannot tell beforehand"}), 501
        return jsonify({"refused": None, **vendor.reach(rules)}), 200
    except responder_wire.Declined as exc:
        return jsonify({"refused": str(exc)}), 200
    except responder_wire.ResponderError as exc:
        logger.warning("Preview failed: %s", _safe_log(exc))
        return jsonify({"error": "The host did not answer"}), 502
    except ProposalError as exc:
        logger.warning("Refusing preview: %s", _safe_log(exc))
        return jsonify({"error": "proposal verification failed"}), 403
    except ContainmentError as exc:
        return jsonify({"error": exc.message}), exc.status
    except ValueError as exc:
        logger.warning("Cannot preview: %s", _safe_log(exc))
        return jsonify({"error": "proposal is not enforceable"}), 422
    except Exception as exc:
        logger.error("Preview error: %s", exc)
        return jsonify({"error": "Failed to look this up"}), 500


@app.route("/api/v1/containment/address", methods=["POST"])
@require_role("admin")
@require_tenant
def block_address():
    """Block traffic with an address or network that the admin names.

    The host refuses its own addresses, its gateway and anything too wide.
    """
    data = request.get_json(silent=True) or {}
    approver = (getattr(g, "current_user", {}) or {}).get("username")
    if not approver:
        return jsonify({"error": "authenticated approver required"}), 403
    reason = data.get("reason")
    if not isinstance(reason, str) or not 3 <= len(reason.strip()) <= 200:
        return jsonify({"error": "Say why, in 3 to 200 characters"}), 400
    try:
        network, rules = _block_rules(data.get("address"))
        action = _containment().apply(
            rules=rules,
            vendor_name=app.config["ENFORCEMENT_DEFAULT_VENDOR"],
            reference="manual",
            ttl_seconds=clamp_ttl(
                data.get("ttl_seconds"), app.config["ENFORCEMENT_DEFAULT_TTL_SECONDS"]
            ),
            approver=approver,
            tenant_id=get_tenant_id(),
            detail={
                "action_type": "block",
                "source": "manual",
                "address": str(network),
                "reason": reason.strip(),
            },
        )
    except ContainmentError as exc:
        return jsonify({"error": exc.message}), exc.status
    except Exception as exc:
        logger.error("Block address error: %s", exc)
        return jsonify({"error": "Failed to block the address"}), 500
    return jsonify({"enforcement_action": action}), 201


@app.route("/api/v1/containment/<action_id>/release", methods=["POST"])
@require_role("admin")
@require_tenant
def release_containment(action_id):
    """Undo an action before it expires."""
    approver = (getattr(g, "current_user", {}) or {}).get("username") or "admin"
    try:
        released = _containment().release(
            action_id, approver=approver, tenant_id=get_tenant_id()
        )
    except ContainmentError as exc:
        return jsonify({"error": exc.message}), exc.status
    except Exception as exc:
        logger.error("Release error: %s", exc)
        return jsonify({"error": "Failed to release"}), 500
    return jsonify({"enforcement_action": released}), 200


@app.route("/enforcement/<entity>", methods=["GET"])
def get_enforcement_state(entity):
    """Read the current enforcement state for an entity (copilot read-back).

    Authenticated with the internal service token -- the copilot calls this, not
    a JWT user. Read-only: returns whether the entity is currently blocked /
    rate-limited / none, plus any active reversible action and its remaining TTL,
    so the analyst can ground its answers and avoid re-proposing what's already
    enforced. Pairs with ``POST /enforcement`` (the write path).
    """
    if not _verify_service_token():
        return jsonify({"error": "internal service token required"}), 401
    try:
        rows = enforcement_store.get_active_for_entity(
            entity, tenant_id=get_tenant_id()
        )
        return jsonify(_enforcement_state_view(entity, rows)), 200
    except Exception as exc:
        logger.error("Get enforcement state error for %s: %s", _safe_log(entity), exc)
        return jsonify({"error": "Failed to read enforcement state"}), 500


@app.route("/api/v1/rules/translate", methods=["POST"])
@require_auth
@require_tenant
def translate_rules():
    """
    Translate generic rules to vendor-specific format.

    Request body:
    {
        "rules": [...],
        "target_vendor": "iptables"
    }
    """
    try:
        data = request.get_json()

        rules = data.get("rules", [])
        target_vendor = data.get("target_vendor")

        if not rules or not target_vendor:
            return jsonify({"error": "rules and target_vendor are required"}), 400

        vendor = vendor_factory.get_vendor(target_vendor)
        if not vendor:
            return jsonify({"error": f"Unknown vendor: {target_vendor}"}), 400

        translated = vendor.translate_rules(rules)

        return jsonify(
            {
                "vendor": target_vendor,
                "translated_rules": translated,
                "count": len(translated),
            }
        ), 200

    except Exception as e:
        logger.error(f"Rule translation error: {e}")
        return jsonify({"error": "Failed to translate rules"}), 500


@app.route("/api/v1/vendors", methods=["GET"])
@require_auth
@require_tenant
def get_vendors():
    """Get available firewall vendors."""
    return jsonify({"vendors": vendor_factory.get_available_vendors()}), 200


@app.route("/api/v1/vendors/<vendor_name>/status", methods=["GET"])
@require_auth
@require_tenant
def get_vendor_status(vendor_name):
    """Get vendor connection status."""
    try:
        vendor = vendor_factory.get_vendor(vendor_name)
        if not vendor:
            return jsonify({"error": f"Unknown vendor: {vendor_name}"}), 404

        status = vendor.get_status()
        return jsonify(status), 200

    except Exception as e:
        logger.error(f"Vendor status error: {e}")
        return jsonify({"error": "Failed to get vendor status"}), 500


@app.route("/api/v1/validate", methods=["POST"])
@require_auth
@require_tenant
def validate_policy():
    """Validate a policy without applying it."""
    try:
        data = request.get_json()

        rules = rule_generator.generate(data)
        validation_result = policy_validator.validate(rules)
        conflicts = policy_engine.check_conflicts(rules)

        return jsonify(
            {
                "valid": validation_result["valid"] and not conflicts,
                "validation": validation_result,
                "conflicts": conflicts,
                "rules_preview": rules,
            }
        ), 200

    except Exception as e:
        logger.error(f"Validation error: {e}")
        return jsonify({"error": "Validation failed"}), 500


@app.route("/api/v1/statistics", methods=["GET"])
@require_auth
@require_tenant
def get_statistics():
    """Get policy orchestrator statistics."""
    try:
        stats = policy_engine.get_statistics()
        return jsonify(stats), 200
    except Exception as e:
        logger.error(f"Statistics error: {e}")
        return jsonify({"error": "Failed to get statistics"}), 500


@app.route("/api/v1/policies/auto-apply", methods=["POST"])
@require_auth
@require_role("admin")
@require_tenant
def auto_apply_policy():
    """
    Apply a policy decision emitted by the DRL engine / Flink feed job.

    SECURITY (audit SEC-04 / Wave B3): this endpoint writes firewall rules, so
    it is admin-gated like every other mutating policy route — it previously
    required only authentication, letting any authenticated principal (e.g. a
    viewer or analyst) write enforcement rules, which weakened the
    "write actions require human approval" invariant. DRL is demoted/de-wired,
    so there is no live automated caller today. If the drl_feed_job is ever
    re-wired, its service identity must present an admin role OR be re-routed
    through the human-confirmed propose→approve→enforce path (see the
    enforcement-actions confirm flow), not bypass RBAC here.

    Request body:
    {
        "name": "auto-deny-192.168.1.100-...",
        "action": "DENY" | "RATE_LIMIT" | "MONITOR" | "ALLOW",
        "source": {"ip": "192.168.1.100", "cidr": "/32"},
        "priority": 50,
        "duration": 1800,
        "auto_applied": true,
        "drl_decision": {...}
    }
    """
    try:
        data = request.get_json()
        if not data:
            return jsonify({"error": "Request body required"}), 400

        required = ["name", "action"]
        for field in required:
            if field not in data:
                return jsonify({"error": f"Missing required field: {field}"}), 400

        rules = rule_generator.generate(data)
        validation_result = policy_validator.validate(rules)
        if not validation_result["valid"]:
            return jsonify(
                {
                    "error": "Policy validation failed",
                    "issues": validation_result["issues"],
                }
            ), 400

        # Audited first: if that fails, no policy is stored.
        audit_log(
            AuditCategory.POLICY,
            "policy_auto_applied",
            tenant_id=get_tenant_id(),
            detail={
                "name": data.get("name"),
                "action": data.get("action"),
                "source_ip": data.get("source", {}).get("ip", "n/a"),
                "actor": getattr(g, "current_user", {}).get("username"),
            },
        )

        policy = policy_engine.create_policy(
            data,
            rules=rules,
            auto_applied=True,
            source="drl-engine",
        )

        logger.info(
            "Auto-applied policy: id=%s action=%s source=%s",
            policy["id"],
            data.get("action"),
            data.get("source", {}).get("ip", "n/a"),
        )

        return jsonify(
            {
                "policy_id": policy["id"],
                "status": "applied",
                "action": data.get("action"),
                "auto_applied": True,
            }
        ), 201

    except Exception as e:
        logger.error(f"Auto-apply policy error: {e}")
        return jsonify({"error": "Failed to auto-apply policy"}), 500


# Error handlers
@app.errorhandler(404)
def not_found(e):
    return jsonify({"error": "Endpoint not found"}), 404


@app.errorhandler(500)
def internal_error(e):
    logger.error(f"Internal server error: {e}")
    return jsonify({"error": "Internal server error"}), 500


if __name__ == "__main__":
    app.run(
        host=bind_host(),
        port=int(os.environ.get("PORT", 5004)),
        debug=os.environ.get("FLASK_DEBUG", "false").lower() == "true",
    )
