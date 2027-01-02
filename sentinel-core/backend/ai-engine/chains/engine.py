"""Group signals into attack chains and decide when one is worth opening.

A chain opens for one of two reasons:

* ``alert``    a single command already crossed the detector threshold. The
               chain supplies the story around it.
* ``emergent`` no single command did, but weak signals from one causal group
               add up: enough combined weight, spread over enough tactics,
               close enough in time.

The tactic requirement is what separates an intrusion from an administrator.
Someone debugging a host runs many discovery commands; they rarely also read a
private key, build an archive and upload it.
"""

from __future__ import annotations

import hashlib
import time
import uuid
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable, Iterable, Optional

from chains.cuts import compute_cuts
from chains.graph import ArtifactEdge, Process, ProcessGraph, Step
from chains.signals import (
    BARE_ADDRESS,
    FILES_OVER_SFTP,
    PACKAGE_MANAGERS,
    RAN_DOWNLOADED,
    RAN_RECEIVED,
    RAN_THEN_DELETED,
    ROUTINE_FOR_PACKAGES,
    TACTIC_LABELS,
    Signal,
    in_program_dir,
    tag_event,
)

_CHAIN_NAMESPACE = uuid.UUID("5a5b0f1e-4c1d-5e0b-9f0a-7d1c2e3f4a5b")
_CONTEXT_CHILDREN = 25  # plain children shown under an alert-level process
_MAX_NODES = 300
# A stretch of steps is evaluated again for this long after its last change, in
# which a parent identified late can still alter the picture. Then its result
# stands. Otherwise everything since the start would be redone for every event.
_SETTLES_AFTER = 300.0


@dataclass
class Chain:
    chain_id: str
    anchor_event_id: str
    host: str
    origin: str
    score: float
    severity: str
    title: str
    tactics: list[str]
    techniques: list[str]
    first_seen: float
    last_seen: float
    detected_at: float
    first_alert_at: Optional[float]
    steps: list[Step] = field(repr=False)
    graph: dict = field(repr=False)

    @property
    def event_ids(self) -> list[str]:
        return list(dict.fromkeys(s.event_id for s in self.steps))


def combined_weight(signals: Iterable[Signal]) -> tuple[float, int]:
    """(noisy-or over distinct techniques, number of distinct tactics).

    Repeating a technique adds nothing: ``ps`` run forty times is still one
    weak observation.
    """
    best: dict[str, float] = {}
    tactics = set()
    for signal in signals:
        best[signal.technique] = max(best.get(signal.technique, 0.0), signal.weight)
        tactics.add(signal.tactic)
    miss = 1.0
    for weight in best.values():
        miss *= 1.0 - weight
    return 1.0 - miss, len(tactics)


def _was_received(edge: ArtifactEdge) -> bool:
    return in_program_dir(edge.path) and edge.writer.name == "scp"


def severity_of(score: float) -> str:
    # Same bands as node_scoring.score_event.
    return "critical" if score >= 0.9 else "high" if score >= 0.7 else "medium"


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat()


class ChainEngine:
    def __init__(
        self,
        window: float = 1800.0,
        min_score: float = 0.6,
        min_tactics: int = 3,
        max_processes: int = 50_000,
        clock: Callable[[], float] = time.monotonic,
    ):
        self.window = window
        self.min_score = min_score
        self.min_tactics = min_tactics
        self.graph = ProcessGraph(max_processes=max_processes)
        self._clock = clock
        # What identifies a stretch -> (when it became like that, its result)
        self._results: dict[tuple, tuple[float, Optional[Chain]]] = {}

    def ingest(
        self,
        event_id: str,
        event: dict,
        expected: Callable[[str], bool] = lambda _path: False,
    ) -> list[Signal]:
        # A failed exec left the process unchanged. Shells probing PATH produce
        # several per command.
        if event.get("event_type", "execve") != "execve" or not event.get(
            "success", True
        ):
            return []
        known = len(self.graph.artifacts)
        proc = self.graph.add(event_id, event)
        signals = tag_event(event, expected)
        for edge in self.graph.artifacts[known:]:
            found = None
            if _was_received(edge):
                found = RAN_RECEIVED
            elif any(s.name == BARE_ADDRESS for s, _ in edge.writer.signals):
                found = RAN_DOWNLOADED
                self.graph.remember_run(proc, edge.path)
            # A weaker signal of the same kind says less than where it came from.
            same = [s for s in signals if found and s.technique == found.technique]
            if found and all(s.weight <= found.weight for s in same):
                signals = [s for s in signals if s not in same] + [found]
        if signals and self._run_by_package_manager(proc):
            signals = [
                s
                for s in signals
                if s.is_alert or s.technique not in ROUTINE_FOR_PACKAGES
            ]
        self.graph.mark(proc, signals)
        ran = self.graph.deleted_by(proc, event)
        if ran and not self._run_by_package_manager(proc):
            for owner in ran:
                found = [RAN_THEN_DELETED]
                if self.graph.moved_files(owner):
                    found += [FILES_OVER_SFTP, RAN_RECEIVED]
                known_of = {s.technique for s, _ in owner.signals}
                self.graph.mark(
                    owner, [s for s in found if s.technique not in known_of]
                )
        return signals

    def _run_by_package_manager(self, proc: Process) -> bool:
        return any(
            # Any user can run dpkg on a private directory with a hook. Only as
            # root does it install packages.
            image.exe in PACKAGE_MANAGERS and image.uid == 0
            for ancestor in self.graph.ancestry(proc)
            for image in ancestor.images
        )

    # --- evaluation --------------------------------------------------------

    def chains(self) -> list[Chain]:
        """Every chain currently open, oldest first."""
        now = self._clock()
        results = {}
        for steps, artifacts in self._causal_groups():
            for segment in self._segments(steps):
                key = (
                    segment[0].event_id,
                    segment[-1].event_id,
                    len(segment),
                    len(artifacts),
                )
                since, chain = self._results.get(key, (now, None))
                if now - since < _SETTLES_AFTER:
                    chain = self._evaluate(segment, artifacts)
                results[key] = (since, chain)
        self._results = results
        out = [chain for _since, chain in results.values() if chain is not None]
        return sorted(out, key=lambda c: (c.first_seen, c.chain_id))

    def _causal_groups(self) -> list[tuple[list[Step], list[ArtifactEdge]]]:
        """Partition signals by process tree, joining trees that share a
        written-then-executed file."""
        leader: dict[str, str] = {}

        def find(key: str) -> str:
            leader.setdefault(key, key)
            while leader[key] != key:
                leader[key] = leader[leader[key]]
                key = leader[key]
            return key

        edges = []
        for edge in self.graph.artifacts:
            a = find(self.graph.root(edge.writer).key)
            b = find(self.graph.root(edge.runner).key)
            leader[b] = a
            edges.append((a, edge))

        steps: dict[str, list[Step]] = defaultdict(list)
        for proc in self.graph.suspects.values():
            group = find(self.graph.root(proc).key)
            steps[group] += [
                Step(image.ts, image.event_id, proc, signal, image)
                for signal, image in proc.signals
            ]
        artifacts: dict[str, list[ArtifactEdge]] = defaultdict(list)
        for key, edge in edges:
            artifacts[find(key)].append(edge)
        return [
            (sorted(found, key=lambda s: (s.ts, s.event_id)), artifacts[group])
            for group, found in steps.items()
        ]

    def _segments(self, steps: list[Step]) -> Iterable[list[Step]]:
        """Split where nothing suspicious happened for a whole window."""
        current: list[Step] = []
        for step in steps:
            if current and step.ts - current[-1].ts > self.window:
                yield current
                current = []
            current.append(step)
        if current:
            yield current

    def _evaluate(
        self, steps: list[Step], artifacts: list[ArtifactEdge]
    ) -> Optional[Chain]:
        detected_at, origin, peak = None, "", 0.0
        # Distinct signals inside the window, with counts. There are only a few
        # dozen kinds, so a flood of one command stays cheap to evaluate.
        in_window: Counter[Signal] = Counter()
        start = 0
        for step in steps:
            in_window[step.signal] += 1
            while step.ts - steps[start].ts > self.window:
                in_window[steps[start].signal] -= 1
                if not in_window[steps[start].signal]:
                    del in_window[steps[start].signal]
                start += 1
            weight, tactics = combined_weight(in_window)
            peak = max(peak, weight)
            if detected_at is None:
                if step.signal.is_alert:
                    detected_at, origin = step.ts, "alert"
                elif weight >= self.min_score and tactics >= self.min_tactics:
                    detected_at, origin = step.ts, "emergent"
        if detected_at is None:
            return None

        tactics_seen = list(dict.fromkeys(s.signal.tactic for s in steps))
        first = steps[0]
        members, edges = self._members(steps, artifacts)
        return Chain(
            chain_id=str(
                uuid.uuid5(_CHAIN_NAMESPACE, f"{first.proc.host}|{first.event_id}")
            ),
            anchor_event_id=first.event_id,
            host=first.proc.host,
            origin=origin,
            score=round(peak, 4),
            severity=severity_of(peak),
            title=_title(steps, tactics_seen),
            tactics=tactics_seen,
            techniques=list(dict.fromkeys(s.signal.technique for s in steps)),
            first_seen=first.ts,
            last_seen=steps[-1].ts,
            detected_at=detected_at,
            first_alert_at=next((s.ts for s in steps if s.signal.is_alert), None),
            steps=steps,
            graph=self._snapshot(steps, members, edges, detected_at),
        )

    # --- snapshot ----------------------------------------------------------

    def _members(
        self, steps: list[Step], artifacts: list[ArtifactEdge]
    ) -> tuple[dict[str, Process], list[ArtifactEdge]]:
        """The processes worth showing: every suspect, how it got there, and
        what an alert-level process went on to start."""
        members: dict[str, Process] = {}

        def include(proc: Process) -> None:
            for node in self.graph.ancestry(proc):
                if node.key in members:
                    break
                members[node.key] = node

        for step in steps:
            include(step.proc)
        roots = {self.graph.root(s.proc).key for s in steps}
        edges = []
        for edge in artifacts:
            joins_trees = (
                self.graph.root(edge.writer).key != self.graph.root(edge.runner).key
            )
            touches = edge.writer.key in members or edge.runner.key in members
            reaches = self.graph.root(edge.runner).key in roots
            if touches or (joins_trees and reaches):
                include(edge.writer)
                include(edge.runner)
                edges.append(edge)
        for step in steps:
            if step.signal.is_alert:
                for child in list(step.proc.children.values())[:_CONTEXT_CHILDREN]:
                    members.setdefault(child.key, child)
        return members, edges

    def _most_relevant(
        self, steps: list[Step], members: dict[str, Process]
    ) -> list[Process]:
        """What to show when not everything fits.

        What raised an alert comes first, newest before oldest, since that is
        what an operator has to act on. Otherwise a few hundred harmless oddities
        run beforehand would hide it. Then how it came about, then the other
        suspects by weight, then context.
        """
        alerts: dict[str, Process] = {}
        weights: dict[str, float] = {}
        for step in steps:
            key = step.proc.key
            weights[key] = max(weights.get(key, 0.0), step.signal.weight)
            if step.signal.is_alert:
                alerts[key] = step.proc

        def rank(proc: Process) -> tuple:
            if proc.key in alerts:
                return (0, 0)
            # Nearest ancestors first, so that nesting one alert deeply cannot
            # crowd out how the others came about.
            if proc.key in distance:
                return (1, distance[proc.key])
            return (2, -weights.get(proc.key, 0.0))

        distance: dict[str, int] = {}
        for proc in alerts.values():
            for steps_away, node in enumerate(self.graph.ancestry(proc)):
                if steps_away >= distance.get(node.key, _MAX_NODES):
                    break
                distance[node.key] = steps_away
        newest_first = sorted(members.values(), key=lambda p: (-p.start, p.key))
        return sorted(newest_first, key=rank)[:_MAX_NODES]

    def _snapshot(
        self,
        steps: list[Step],
        members: dict[str, Process],
        edges: list[ArtifactEdge],
        detected_at: float,
    ) -> dict:
        shown = members.values()
        if len(shown) > _MAX_NODES:
            # A child whose parent was dropped renders as a root, so the result
            # says that the view is partial.
            shown = self._most_relevant(steps, members)
        ordered = sorted(shown, key=lambda p: (p.start, p.key))
        # The process an operator picks is named by this id, perhaps on a page some
        # minutes old, so it must never come to mean another process.
        ids = {
            p.key: "p" + hashlib.sha256(p.key.encode()).hexdigest()[:16]
            for p in ordered
        }
        signals_by_proc: dict[str, list[dict]] = defaultdict(list)
        for step in steps:
            signals_by_proc[step.proc.key].append(
                {
                    "ts": iso(step.ts),
                    "event_id": step.event_id,
                    "technique": step.signal.technique,
                    "name": step.signal.name,
                    "tactic": step.signal.tactic,
                    "weight": step.signal.weight,
                    "alert": step.signal.is_alert,
                    "reason": step.signal.reason,
                }
            )
        nodes = []
        for proc in ordered:
            parent = proc.parent if proc.parent and proc.parent.key in ids else None
            nodes.append(
                {
                    "id": ids[proc.key],
                    "pid": proc.pid,
                    "uid": proc.uid,
                    "name": proc.name,
                    "ghost": proc.ghost,
                    "start": iso(proc.start),
                    "parent": ids[parent.key] if parent else None,
                    "inferred": bool(parent and proc.inferred_parent),
                    "commands": [
                        {
                            "ts": iso(i.ts),
                            "exe": i.exe,
                            "argv": list(i.argv),
                        }
                        for i in proc.images
                    ],
                    "signals": signals_by_proc.get(proc.key, []),
                }
            )
        cuts, best = compute_cuts(ordered, steps, edges, detected_at)
        return {
            "nodes": nodes,
            "artifacts": [
                {
                    "from": ids[e.writer.key],
                    "to": ids[e.runner.key],
                    "path": e.path,
                    "written": iso(e.written),
                    "run": iso(e.run),
                }
                for e in edges
                if e.writer.key in ids and e.runner.key in ids
            ],
            "cuts": {
                ids[key]: {**cut, "blocks": sorted(ids[k] for k in cut["blocks"])}
                for key, cut in cuts.items()
            },
            "best_cut": ids[best] if best else None,
            "truncated": len(members) > len(ordered),
        }


def _title(steps: list[Step], tactics: list[str]) -> str:
    labels = [TACTIC_LABELS.get(t, t) for t in tactics]
    if len(labels) == 1:
        return f"{steps[0].signal.name} by {steps[0].proc.name}"
    if len(labels) > 4:
        labels = labels[:3] + [f"{len(labels) - 3} more"]
    return " → ".join(labels)
