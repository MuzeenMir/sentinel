import { api } from "./api";

export interface CopilotProposal {
  proposal_id: string;
  executed: boolean;
  reversible: boolean;
  ttl_seconds: number;
  entity_id?: string;
  action_type?: string;
  rationale?: string;
  confirm_via?: string;
  // Tamper-evidence (backend C4): proposals are signed + single-use + TTL.
  nonce?: string;
  issued_at?: number;
  signature?: string;
}

export interface SummarizeResponse {
  session_id: string;
  entity_id: string;
  summary: string;
  grounded: boolean;
  citations: string[];
  // Verifiable citation provenance (backend C2): record id -> source hash.
  citation_provenance: Record<string, string>;
  proposals: CopilotProposal[];
}

export interface AskResponse {
  session_id: string;
  answer: string;
  grounded: boolean;
  citations: string[];
  citation_provenance: Record<string, string>;
  proposals: CopilotProposal[];
}

/** One entry in the auto-triage approval queue: an alert the worker triaged,
 * its grounded verdict, and the reversible proposal awaiting confirmation. */
export interface PendingProposal {
  alert_id: number;
  severity: string;
  comm?: string;
  exe?: string;
  hostname?: string;
  summary?: string;
  triage_text?: string;
  citations: string[];
  proposal: CopilotProposal;
  created_at?: string;
  /** What was run, with secrets masked. */
  command?: string | null;
  kind?: string;
  /** How many of this kind are waiting. There may be more than are listed. */
  times?: number;
  /** The alert that the explanation was written for. */
  explained_for?: number | null;
}

export interface ProposalsResponse {
  proposals: PendingProposal[];
}

/**
 * Analyst-copilot client. The copilot is advisory only: it summarizes, answers
 * with citations, and *proposes* reversible enforcement. Carrying a proposal
 * out is a separate call made by a signed-in admin: `containmentApi.approve`.
 */
// Routed through the api-gateway under the standard /api/v1 prefix; the gateway
// proxies /api/v1/copilot/* to the llm-gateway's /copilot/* endpoints.
/** The most the server returns at once. */
export const MAX_PROPOSALS = 200;

export const copilotApi = {
  summarize: (entityId: string) =>
    api.post<SummarizeResponse>("/api/v1/copilot/summarize", {
      entity_id: entityId,
    }),
  ask: (sessionId: string, question: string) =>
    api.post<AskResponse>("/api/v1/copilot/ask", {
      session_id: sessionId,
      question,
    }),
  propose: (
    entityId: string,
    actionType: string,
    rationale: string,
    ttlSeconds = 900,
  ) =>
    api.post<{ proposal: CopilotProposal }>("/api/v1/copilot/propose", {
      entity_id: entityId,
      action_type: actionType,
      rationale,
      ttl_seconds: ttlSeconds,
    }),
  // Read-only approval queue: the reversible actions the auto-triage worker
  // drafted from detector alerts, awaiting one-click human confirmation.
  listProposals: (limit = MAX_PROPOSALS) =>
    api.get<ProposalsResponse>("/api/v1/copilot/proposals", {
      params: { limit },
    }),
};
