import { api } from "./api";

export type ChainOrigin = "alert" | "emergent";

export interface ChainSummary {
  chain_id: string;
  hostname: string;
  status: "open" | "merged";
  merged_into: string | null;
  /** "emergent" means no single command crossed the alert threshold. */
  origin: ChainOrigin;
  severity: string;
  score: number;
  title: string;
  tactics: string[];
  techniques: string[];
  step_count: number;
  first_seen: string;
  last_seen: string;
  detected_at: string;
  first_alert_at: string | null;
}

export interface ChainSignal {
  ts: string;
  event_id: string;
  technique: string;
  name: string;
  tactic: string;
  weight: number;
  alert: boolean;
  reason: string;
}

export interface ChainNode {
  id: string;
  pid: number;
  uid: number | null;
  name: string;
  /** Known only as a parent pid: it forked without running a program. */
  ghost: boolean;
  start: string;
  parent: string | null;
  /** The parent link comes from the audit session, not from a reported ppid. */
  inferred: boolean;
  commands: { ts: string; exe: string; argv: string[] }[];
  signals: ChainSignal[];
}

export interface ChainArtifact {
  from: string;
  to: string;
  path: string;
  written: string;
  run: string;
}

/** What stopping one process, at the moment of detection, would have changed. */
export interface ChainCut {
  blocks: string[];
  prevented: number;
  remaining: number;
  share: number;
  collateral: number;
  inferred: boolean;
}

export interface ChainGraph {
  nodes: ChainNode[];
  artifacts: ChainArtifact[];
  cuts: Record<string, ChainCut>;
  best_cut: string | null;
  truncated: boolean;
}

export interface ChainAlert {
  id: number;
  source_event_id: string;
  severity: string;
  summary: string;
  triage_text: string | null;
}

export interface ChainDetail extends ChainSummary {
  graph: ChainGraph;
  alerts: ChainAlert[];
}

export interface NodeOverview {
  /** When the sensor last reported anything; null if it never has. */
  last_event_at: string | null;
  /** Measured by the server, so a wrong browser clock does not matter. */
  seconds_since_event: number | null;
  /** How far the detector is behind the sensor; null if that is unknown. */
  detector_seconds_behind: number | null;
  chains_by_severity: Record<string, number>;
  alerts_by_hour: { hour: string; alerts: number }[];
}

export const chainsApi = {
  overview: () => api.get<NodeOverview>("/api/v1/node/overview"),
  list: () => api.get<{ chains: ChainSummary[] }>("/api/v1/chains"),
  get: (id: string) =>
    api.get<ChainDetail>(`/api/v1/chains/${encodeURIComponent(id)}`),
};
