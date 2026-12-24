"""Score the chain engine against recorded process traces.

    python evals/chains/run.py            # table
    python evals/chains/run.py --json     # machine-readable

Each trace is replayed with an audit session id and without one, because
daemons have none and lineage has less to work with there.
"""

from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

from chains import ChainEngine  # noqa: E402
from node_scoring import score_event  # noqa: E402


def load(path: Path) -> list[dict]:
    return [json.loads(line) for line in gzip.open(path, "rt", encoding="utf-8")]


def replay(events: list[dict], session: int | None) -> tuple[ChainEngine, int]:
    engine = ChainEngine()
    alerts = 0
    for i, event in enumerate(events):
        event = {**event, "ses": session}
        alerts += score_event(event)["is_threat"]
        engine.ingest(f"{i}-0", event)
    return engine, alerts


def evaluate() -> list[dict]:
    rows = []
    for path in sorted((HERE / "traces").glob("*.jsonl.gz")):
        kind, name = path.name.removesuffix(".jsonl.gz").split(".", 1)
        events = load(path)
        for session in (4, None):
            engine, alerts = replay(events, session)
            chains = engine.chains()
            top = max(chains, key=lambda c: len(c.steps), default=None)
            rows.append(
                {
                    "kind": kind,
                    "name": name,
                    "session": session is not None,
                    "execs": len(events),
                    "alerts": alerts,
                    "chains": len(chains),
                    "origin": top.origin if top else None,
                    "severity": top.severity if top else None,
                    "steps": len(top.steps) if top else 0,
                    "tactics": top.tactics if top else [],
                }
            )
    return rows


def main() -> None:
    rows = evaluate()
    if "--json" in sys.argv:
        print(json.dumps(rows, indent=2))
        return
    print(
        f"{'trace':<28}{'session':<9}{'execs':>6}{'alerts':>8}{'chains':>8}"
        f"{'steps':>7}  origin / severity / tactics"
    )
    for r in rows:
        story = (
            f"{r['origin']} / {r['severity']} / {', '.join(r['tactics'])}"
            if r["chains"]
            else "-"
        )
        print(
            f"{r['kind'] + '.' + r['name']:<28}{'yes' if r['session'] else 'no':<9}"
            f"{r['execs']:>6}{r['alerts']:>8}{r['chains']:>8}{r['steps']:>7}  {story}"
        )


if __name__ == "__main__":
    main()
