import { isAxiosError } from "axios";
import { api } from "./api";
import type { CopilotProposal } from "./copilot";

/** What a freeze could not confirm as stopped. Absent if there was nothing. */
export interface MissedByFreeze {
  not_stopped?: number[];
  incomplete?: "" | "growing" | "exited" | "timeout";
}

export interface EnforcementAction extends MissedByFreeze {
  action_id: string;
  expires_at?: string;
  rollback_state: string;
}

export interface ContainmentAction extends MissedByFreeze {
  action_id: string;
  /** "partial" is in force like "active", but did not reach everything. */
  state:
    | "pending"
    | "active"
    | "partial"
    | "confirmed"
    | "reverted"
    | "revert_failed";
  permanent: boolean;
  created_at: string;
  expires_at: string | null;
  ended_at: string | null;
  reason: string | null;
  kind: "process" | "address" | "rate_limit";
  target: string | null;
  pid?: number;
  process_count?: number;
  chain_id?: string | null;
  alert_id?: number | null;
}

export interface ContainmentOverview {
  target: { name: string; available: boolean; dry_run: boolean };
  actions: ContainmentAction[];
}

/** What is about to be approved, as the action itself would be asked for. */
export type Intended =
  | { proposal: CopilotProposal }
  | { chain_id: string; node_id: string }
  | { address: string };

/** What an action would affect at this moment. */
export interface Reach {
  /** Why the host would refuse it. Then there is nothing else. */
  refused: string | null;
  kind?: "process" | "address";
  /** Time ran out, so there may be more. */
  incomplete?: boolean;
  process_count?: number;
  programs?: { name: string; count: number }[];
  ports?: { protocol: string; port: number }[];
  /** They may serve ports that are not listed. */
  ports_unclear?: boolean;
  connection_count?: number;
  connections?: { incoming: boolean; port: number; count: number }[];
}

type Applied = { enforcement_action: EnforcementAction };

/** Every call here needs an admin, and all but the first two change the host. */
export const containmentApi = {
  list: () => api.get<ContainmentOverview>("/api/v1/containment"),
  preview: (intended: Intended) =>
    api.post<Reach>("/api/v1/containment/preview", intended),
  /** Carry out a proposal the signed-in admin has just approved. */
  approve: (proposal: CopilotProposal) =>
    api.post<Applied>("/api/v1/enforcement", { proposal }),
  freeze: (chainId: string, nodeId: string, ttlSeconds: number) =>
    api.post<Applied>("/api/v1/containment/process", {
      chain_id: chainId,
      node_id: nodeId,
      ttl_seconds: ttlSeconds,
    }),
  block: (address: string, reason: string, ttlSeconds: number) =>
    api.post<Applied>("/api/v1/containment/address", {
      address,
      reason,
      ttl_seconds: ttlSeconds,
    }),
  release: (actionId: string) =>
    api.post<Applied>(`/api/v1/containment/${actionId}/release`),
  keep: (actionId: string) =>
    api.post<Applied>(`/api/v1/containment/${actionId}/keep`),
};

/** What the server said went wrong, so a refusal is never shown as success. */
export function failureReason(error: unknown): string {
  if (isAxiosError(error)) {
    const message = (error.response?.data as { error?: string } | undefined)
      ?.error;
    if (message) return message;
    if (error.response?.status === 403) return "Only an admin can do this.";
  }
  return "The server could not be reached.";
}

export const untilText = (iso?: string | null) =>
  iso
    ? `until ${new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`
    : "until released";
