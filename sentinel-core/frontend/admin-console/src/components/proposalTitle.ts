import type { CopilotProposal } from "../services/copilot";

/** The action in words. */
export function proposalTitle(proposal: CopilotProposal): string {
  const target = proposal.entity_id ?? "unknown";
  switch (proposal.action_type) {
    case "freeze":
      return `Freeze the process behind alert ${target.replace("alert-", "")}`;
    case "rate_limit":
      return `Limit traffic with ${target}`;
    default:
      return `Block ${target}`;
  }
}
