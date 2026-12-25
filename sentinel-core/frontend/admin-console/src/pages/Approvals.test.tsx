import { describe, it, expect, beforeEach, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { Approvals } from "./Approvals";

const mockList = vi.fn();
const mockApprove = vi.fn();

vi.mock("../services/copilot", () => ({
  copilotApi: {
    listProposals: (...args: unknown[]) => mockList(...args),
  },
}));
vi.mock("../services/containment", async (original) => ({
  ...(await original<typeof import("../services/containment")>()),
  containmentApi: { approve: (...args: unknown[]) => mockApprove(...args) },
}));

function renderPage() {
  const queryClient = new QueryClient({
    defaultOptions: {
      queries: { retry: false, gcTime: 0 },
      mutations: { retry: false },
    },
  });
  return render(
    <QueryClientProvider client={queryClient}>
      <MemoryRouter>
        <Approvals />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const PROPOSAL = {
  proposal_id: "proposal:xyz",
  executed: false,
  reversible: true,
  ttl_seconds: 900,
  entity_id: "host-9",
  action_type: "quarantine",
  rationale: "auto-triage: reverse shell tooling",
  signature: "sig",
  nonce: "n1",
  issued_at: 1,
};

describe("Approvals", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mockList.mockResolvedValue({
      data: {
        proposals: [
          {
            alert_id: 7,
            severity: "critical",
            comm: "nc",
            exe: "/usr/bin/nc",
            hostname: "host-9",
            summary: "offensive tool 'nc'",
            triage_text: "Reverse shell tooling executed [node_alert:7].",
            citations: ["node_alert:7"],
            proposal: PROPOSAL,
            created_at: "2026-07-08T04:00:00+00:00",
          },
        ],
      },
    });
    mockApprove.mockResolvedValue({
      data: {
        enforcement_action: {
          action_id: "enf_1",
          expires_at: "2026-12-24T12:15:00Z",
          rollback_state: "active",
        },
      },
    });
  });

  it("renders the pending queue with grounded triage and citations", async () => {
    renderPage();
    expect(
      await screen.findByText(/Reverse shell tooling executed/),
    ).toBeInTheDocument();
    // Cited alert id appears in the header AND as a citation chip.
    expect(screen.getAllByText("node_alert:7").length).toBeGreaterThanOrEqual(
      1,
    );
    expect(screen.getByText("critical")).toBeInTheDocument();
    expect(screen.getByTestId("proposal-card")).toBeInTheDocument();
  });

  it("confirms a proposal only after the human confirms in the dialog", async () => {
    const user = userEvent.setup();
    renderPage();

    await screen.findByTestId("proposal-card");
    // Rendering must NOT have executed anything.
    expect(mockApprove).not.toHaveBeenCalled();

    await user.click(
      screen.getByRole("button", { name: /review and approve/i }),
    );
    // Opening the dialog still must not confirm.
    expect(mockApprove).not.toHaveBeenCalled();

    const confirmBtn = await screen.findByRole("button", {
      name: /approve and apply/i,
    });
    await user.click(confirmBtn);

    await waitFor(() => expect(mockApprove).toHaveBeenCalledTimes(1));
    expect(mockApprove).toHaveBeenCalledWith(PROPOSAL);
    expect(await screen.findByText(/^In force until/)).toBeInTheDocument();
    expect(screen.queryByTestId("proposal-card")).not.toBeInTheDocument();
  });

  it("warns when the approved freeze missed something", async () => {
    mockApprove.mockResolvedValue({
      data: {
        enforcement_action: {
          action_id: "enf_1",
          expires_at: "2026-12-24T12:15:00Z",
          rollback_state: "partial",
          not_stopped: [43, 44],
        },
      },
    });
    const user = userEvent.setup();
    renderPage();
    await user.click(
      await screen.findByRole("button", { name: /review and approve/i }),
    );
    await user.click(
      screen.getByRole("button", { name: /approve and apply/i }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Partly frozen: 2 processes still running.",
    );
    expect(screen.getByText(/^In force until/)).toBeInTheDocument();
  });

  it("never shows success when the host refused", async () => {
    mockApprove.mockRejectedValue({
      isAxiosError: true,
      response: {
        status: 502,
        data: { error: "the process has already exited" },
      },
    });
    const user = userEvent.setup();
    renderPage();
    await user.click(
      await screen.findByRole("button", { name: /review and approve/i }),
    );
    await user.click(
      screen.getByRole("button", { name: /approve and apply/i }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Nothing was changed: the process has already exited",
    );
    expect(screen.queryByText(/In force/)).not.toBeInTheDocument();
    expect(screen.getByTestId("proposal-card")).toBeInTheDocument();
  });

  it("shows an empty state when nothing is pending", async () => {
    mockList.mockResolvedValue({ data: { proposals: [] } });
    renderPage();
    expect(await screen.findByText(/No pending proposals/)).toBeInTheDocument();
  });

  it("puts repeats under the latest, each with its own approval", async () => {
    const item = (id: number, kind: string) => ({
      alert_id: id,
      severity: "high",
      comm: "run",
      hostname: "host-9",
      command: `/tmp/job/run ${id}`,
      kind,
      times: kind === "a" ? 5 : 1,
      explained_for: 3,
      triage_text: `Text for ${kind}.`,
      citations: [],
      proposal: { ...PROPOSAL, proposal_id: `proposal:${id}` },
    });
    mockList.mockResolvedValue({
      data: { proposals: [item(9, "a"), item(7, "b"), item(8, "a")] },
    });
    renderPage();
    const more = await screen.findByText(/^4 earlier like this, of/);
    expect(more).toHaveTextContent("of which 1 are listed");
    expect(screen.getAllByText("Text for a.")).toHaveLength(1);
    expect(screen.getAllByText(/Written for alert 3/)).toHaveLength(2);
    expect(screen.getByText("/tmp/job/run 9")).toBeVisible();
    expect(screen.getByText("/tmp/job/run 7")).toBeVisible();
    const hidden = screen.getByText("/tmp/job/run 8");
    expect(more.closest("details")).toContainElement(hidden);
    expect(more.closest("details")).not.toHaveAttribute("open");
  });
});
