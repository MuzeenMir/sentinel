import { api } from "./api";

/** Activity an admin has said is normal on this node, so it raises no alert. */
export interface ExpectedEntry {
  id: number;
  /** A directory, or with a * at its end, everything that starts like it. */
  path: string;
  uid: number;
  reason: string;
  created_by: string;
  created_at: string;
  ends_at: string;
  times_used: number;
  last_used_at: string | null;
}

export const expectedApi = {
  list: () => api.get<{ entries: ExpectedEntry[] }>("/api/v1/node/expected"),
  add: (entry: { path: string; uid: number; reason: string; days: number }) =>
    api.post<{ id: number }>("/api/v1/node/expected", entry),
  end: (id: number) => api.post(`/api/v1/node/expected/${id}/end`),
};
