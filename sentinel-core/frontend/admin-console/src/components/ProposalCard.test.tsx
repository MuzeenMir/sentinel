import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ProposalCard } from "./ProposalCard";
import type { CopilotProposal } from "../services/copilot";

const proposal: CopilotProposal = {
  proposal_id: "proposal:p1",
  executed: false,
  reversible: true,
  ttl_seconds: 900,
  entity_id: "host-1",
  action_type: "block",
  rationale: "repeated failed logins",
  signature: "sig-abc",
};

const mockPreview = vi.fn();
vi.mock("../services/containment", async (original) => ({
  ...(await original<typeof import("../services/containment")>()),
  containmentApi: { preview: (...args: unknown[]) => mockPreview(...args) },
}));

function renderCard(onConfirm: (p: CopilotProposal) => void) {
  mockPreview.mockResolvedValue({
    data: { refused: null, kind: "address", connections: [] },
  });
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ProposalCard proposal={proposal} onConfirm={onConfirm} />
    </QueryClientProvider>,
  );
}

describe("ProposalCard", () => {
  it("renders as proposed and does not execute on render or on opening the dialog", async () => {
    const onConfirm = vi.fn();
    const user = userEvent.setup();
    renderCard(onConfirm);

    expect(screen.getByText(/proposed — not executed/i)).toBeInTheDocument();
    expect(onConfirm).not.toHaveBeenCalled();

    await user.click(
      screen.getByRole("button", { name: /review and approve/i }),
    );
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    // It looks at what the action would affect, and no more than that.
    expect(mockPreview).toHaveBeenCalledWith({ proposal });
    // Opening the dialog must NOT execute the action.
    expect(onConfirm).not.toHaveBeenCalled();
  });

  it("executes only after explicit human confirmation", async () => {
    const onConfirm = vi.fn();
    const user = userEvent.setup();
    renderCard(onConfirm);

    await user.click(
      screen.getByRole("button", { name: /review and approve/i }),
    );
    await user.click(
      screen.getByRole("button", { name: /approve and apply/i }),
    );

    expect(onConfirm).toHaveBeenCalledTimes(1);
    expect(onConfirm).toHaveBeenCalledWith(proposal);
  });
});
