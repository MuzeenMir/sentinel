"""Counterfactual containment: what would stopping this process have changed?

The question is asked *at the moment the chain became detectable*, not with
hindsight. Steps that had already happened by then are never counted as
prevented, because no action by this system could have prevented them.

Model: stopping a process stops its running descendants too. A later process is
prevented if its parent was stopped or prevented, or if it runs a file whose
writer was prevented. A file written before the cut still exists, so stopping
its author afterwards does not prevent it from running.

The model assumes the attacker does not retry another way, and exec telemetry
has no exit events, so an already-running bystander cannot be counted. Only
commands outside the chain that started later are, as ``collateral``.
"""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING, Iterable, Optional

if TYPE_CHECKING:
    from chains.engine import Step
    from chains.graph import ArtifactEdge, Process

_MAX_WALK = 20_000
_COLLATERAL_COST = 0.02  # weight given up per other command blocked


def compute_cuts(
    members: Iterable["Process"],
    steps: list["Step"],
    artifacts: list["ArtifactEdge"],
    detected_at: float,
) -> tuple[dict[str, dict], Optional[str]]:
    """Return ({process key: cut}, key of the best cut or None)."""
    members = list(members)
    shown = {p.key for p in members}
    later = [s for s in steps if s.ts > detected_at]
    later_weight = sum(s.signal.weight for s in later)
    # Suspicious processes and whatever led to them, such as "sh -c" wrappers.
    # Blocking those is the point, not a cost.
    involved = set()
    for step in steps:
        node: Optional["Process"] = step.proc
        while node is not None and node.key not in involved:
            involved.add(node.key)
            node = node.parent
    by_proc: dict[str, list["Step"]] = defaultdict(list)
    for step in later:
        by_proc[step.proc.key].append(step)
    feeds: dict[str, list["ArtifactEdge"]] = defaultdict(list)
    for edge in artifacts:
        feeds[edge.writer.key].append(edge)

    cuts: dict[str, dict] = {}
    ranking = []
    for proc in members:
        # A ghost is a pid we never saw run anything: not a safe thing to
        # recommend stopping. Processes born after detection did not exist yet.
        if proc.ghost or proc.boundary or proc.start > detected_at:
            continue
        reached, inferred = _stopped_or_prevented(proc, feeds, detected_at)
        prevented = [s for key in reached for s in by_proc.get(key, [])]
        weight = sum(s.signal.weight for s in prevented)
        collateral = sum(
            1
            for p in reached.values()
            if p.start > detected_at and p.key not in involved
        )
        cuts[proc.key] = {
            # Shown processes whose later activity would not have happened.
            "blocks": [
                p.key
                for p in reached.values()
                if p.key in shown and (p.start > detected_at or p.key in by_proc)
            ],
            "prevented": len(prevented),
            "remaining": len(later) - len(prevented),
            "share": round(weight / later_weight, 4) if later_weight else 0.0,
            "collateral": collateral,
            "inferred": inferred,
        }
        if prevented:
            value = weight - _COLLATERAL_COST * collateral
            # Ties go to the narrowest cut: fewest processes, then latest.
            ranking.append((round(value, 6), -len(reached), proc.start, proc.key))
    return cuts, max(ranking)[-1] if ranking else None


def _stopped_or_prevented(
    target: "Process", feeds: dict[str, list["ArtifactEdge"]], cut_at: float
) -> tuple[dict[str, "Process"], bool]:
    """Everything stopped with ``target`` or unable to start afterwards, and
    whether that relies on a parent link we inferred rather than observed."""
    reached = {target.key: target}
    stack = [target]
    inferred = False
    while stack and len(reached) < _MAX_WALK:
        proc = stack.pop()
        found = []
        for child in proc.children.values():
            found.append(child)
            inferred |= child.inferred_parent
        # Only a write that itself never happened denies the file.
        found += [e.runner for e in feeds.get(proc.key, []) if e.written > cut_at]
        for nxt in found:
            if nxt.key not in reached:
                reached[nxt.key] = nxt
                stack.append(nxt)
    return reached, inferred
