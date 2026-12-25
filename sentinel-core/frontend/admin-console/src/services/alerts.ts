import { api } from "./api";

export type AlertStatus = "new" | "acknowledged" | "resolved";

export type Verb = "acknowledge" | "resolve";

export interface NodeAlert {
  id: number;
  created_at: string;
  severity: string;
  /** Name of the program that ran. */
  comm: string | null;
  hostname: string | null;
  summary: string | null;
  /** What was run, with secrets masked. Alerts from before 2.4 have none. */
  command: string | null;
  /** The same for alerts that say the same about the same program. */
  kind: string;
  /** In a grouped list: how many this stands for, since when, and how many
   * different commands they were. */
  times?: number;
  first_at?: string;
  commands?: number;
  /** Present only when every claim in it cites this node's own data. */
  triage_text: string | null;
  status: AlertStatus;
  changed_by: string | null;
  changed_at: string | null;
  chain: { chain_id: string; title: string } | null;
  /** Where and as whom it ran, if an admin may call that normal. */
  could_be_expected: { path: string; uid: number } | null;
}

export interface AlertPage {
  alerts: NodeAlert[];
  /** How many match both filters. */
  total: number;
  /** How many match the severity filter, whatever their status. */
  by_status: Record<AlertStatus, number>;
}

export interface AlertQuery {
  severity?: string;
  status?: string;
  limit: number;
  offset: number;
  /** One entry for all alerts of a kind that have the same status. */
  grouped?: boolean;
  kind?: string;
}

export const alertsApi = {
  list: (params: AlertQuery) =>
    api.get<AlertPage>("/api/v1/node/alerts", { params }),
  /** ``like`` is the status of a grouped entry, to change all it stands for. */
  change: (id: number, verb: Verb, like?: AlertStatus) =>
    api.post(
      `/api/v1/node/alerts/${id}/${verb}`,
      undefined,
      like ? { params: { like } } : undefined,
    ),
};
