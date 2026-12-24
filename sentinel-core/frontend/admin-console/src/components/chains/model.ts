/** Pure view logic for attack chains: ordering, layout and wording. */
import type {
  ChainCut,
  ChainDetail,
  ChainGraph,
  ChainNode,
  ChainSignal,
} from "../../services/chains";

export const TACTICS: Record<string, string> = {
  execution: "Execution",
  persistence: "Persistence",
  "privilege-escalation": "Privilege escalation",
  "defense-evasion": "Defense evasion",
  "credential-access": "Credential access",
  discovery: "Discovery",
  "lateral-movement": "Lateral movement",
  collection: "Collection",
  "command-and-control": "Command and control",
  exfiltration: "Exfiltration",
  impact: "Impact",
};

export const tacticLabel = (t: string) => TACTICS[t] ?? t;

/** Milliseconds since epoch. Sub-millisecond digits only matter for ordering,
 * which the server has already applied to `nodes`. */
export const ms = (iso: string) => new Date(iso).getTime();

export function formatOffset(from: string, to: string): string {
  const total = Math.max(0, ms(to) - ms(from)) / 1000;
  if (total < 60) return `+${total.toFixed(1)}s`;
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  const s = Math.floor(total % 60);
  return h ? `+${h}h ${m}m` : `+${m}m ${s}s`;
}

export interface Row {
  node: ChainNode;
  depth: number;
  /** Started after the chain became detectable. */
  afterDetection: boolean;
}

/** Processes in the order they started, with their depth in the tree. */
export function toRows(chain: ChainDetail): Row[] {
  const byId = new Map(chain.graph.nodes.map((n) => [n.id, n]));
  const depthOf = (node: ChainNode): number => {
    let depth = 0;
    let parent = node.parent ? byId.get(node.parent) : undefined;
    while (parent && depth < 50) {
      depth += 1;
      parent = parent.parent ? byId.get(parent.parent) : undefined;
    }
    return depth;
  };
  // ISO strings from the server share one format and offset, so comparing text
  // keeps the microseconds that Date would drop.
  return chain.graph.nodes.map((node) => ({
    node,
    depth: depthOf(node),
    afterDetection: node.start > chain.detected_at,
  }));
}

export interface TimedSignal extends ChainSignal {
  nodeId: string;
}

export function orderedSignals(graph: ChainGraph): TimedSignal[] {
  return graph.nodes
    .flatMap((n) => n.signals.map((s) => ({ ...s, nodeId: n.id })))
    .sort((a, b) => (a.ts < b.ts ? -1 : a.ts > b.ts ? 1 : 0));
}

/** The command as typed, newest image last. */
export function commandLine(node: ChainNode): string {
  const last = node.commands[node.commands.length - 1];
  if (!last) return "forked without running a program";
  return last.argv.length ? last.argv.join(" ") : last.exe;
}

export function ancestorsOf(graph: ChainGraph, id: string | null): Set<string> {
  const byId = new Map(graph.nodes.map((n) => [n.id, n]));
  const out = new Set<string>();
  let node = id ? byId.get(id) : undefined;
  while (node && !out.has(node.id)) {
    out.add(node.id);
    node = node.parent ? byId.get(node.parent) : undefined;
  }
  return out;
}

const plural = (n: number, word: string) => `${n} ${word}${n === 1 ? "" : "s"}`;

/** One sentence on what a stop would have achieved, including its cost. */
export function describeCut(
  node: ChainNode,
  cut: ChainCut | undefined,
  detectedAt: string,
): string {
  if (!cut) {
    if (node.ghost)
      return "This process was never seen running a program, so stopping it cannot be evaluated.";
    if (node.start > detectedAt)
      return "This process did not exist yet when the chain was detected.";
    return "Stopping this process cannot be evaluated.";
  }
  const later = cut.prevented + cut.remaining;
  if (later === 0)
    return "No suspicious steps have followed detection, so there is nothing to measure yet.";
  if (cut.prevented === 0)
    return `Stopping this process at detection would not have prevented any of the ${plural(later, "later step")}.`;
  const cost = cut.collateral
    ? `It would also have blocked ${plural(cut.collateral, "other command")}.`
    : "No other commands would have been blocked.";
  return `Stopping this process at detection would have prevented ${cut.prevented} of ${plural(later, "later step")}. ${cost}`;
}
