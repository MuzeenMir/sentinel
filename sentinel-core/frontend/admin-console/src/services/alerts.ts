import { api } from "./api";

export type AlertStatus = "new" | "acknowledged" | "resolved";

export interface NodeAlert {
  id: number;
  created_at: string;
  severity: string;
  /** Name of the program that ran. */
  comm: string | null;
  hostname: string | null;
  summary: string | null;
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
}

export const alertsApi = {
  list: (params: AlertQuery) =>
    api.get<AlertPage>("/api/v1/node/alerts", { params }),
  change: (id: number, verb: "acknowledge" | "resolve") =>
    api.post(`/api/v1/node/alerts/${id}/${verb}`),
};
