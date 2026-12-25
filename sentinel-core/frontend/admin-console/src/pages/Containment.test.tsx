import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { Containment } from "./Containment";
import { useAuthStore } from "../store/authStore";

const list = vi.fn();
const release = vi.fn();
const keep = vi.fn();
const block = vi.fn();
vi.mock("../services/containment", async (original) => ({
  ...(await original<typeof import("../services/containment")>()),
  containmentApi: {
    list: () => list(),
    release: (id: string) => release(id),
    keep: (id: string) => keep(id),
    block: (...args: unknown[]) => block(...args),
  },
}));

const FROZEN = {
  action_id: "enf_1",
  state: "active",
  permanent: false,
  created_at: "2026-12-24T10:00:00Z",
  expires_at: "2026-12-24T10:15:00Z",
  ended_at: null,
  reason: null,
  kind: "process",
  target: "python",
  pid: 42,
  process_count: 3,
  chain_id: "c1",
};
const overview = (actions: object[], target = {}) => ({
  data: {
    target: { name: "host", available: true, dry_run: false, ...target },
    actions,
  },
});

function show(role = "admin") {
  useAuthStore.setState({ user: { id: 1, username: "a", role } as never });
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>
        <Containment />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.clearAllMocks();
  list.mockResolvedValue(overview([FROZEN]));
  release.mockResolvedValue({ data: {} });
  keep.mockResolvedValue({ data: {} });
  block.mockResolvedValue({ data: {} });
});

describe("Containment", () => {
  it("releases at once but asks before keeping", async () => {
    show();
    await userEvent.click(await screen.findByRole("button", { name: "Keep" }));
    expect(keep).not.toHaveBeenCalled();
    await userEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Keep" }),
    );
    expect(keep).toHaveBeenCalledWith("enf_1");
    await userEvent.click(screen.getByRole("button", { name: "Release now" }));
    expect(release).toHaveBeenCalledWith("enf_1");
  });

  async function fillBlock(address: string) {
    await userEvent.type(
      await screen.findByLabelText("Address or network"),
      address,
    );
    await userEvent.type(
      screen.getByLabelText("Reason, for the audit log"),
      "scanning us",
    );
    await userEvent.click(screen.getByRole("button", { name: "Block" }));
  }
  const confirmBlock = () =>
    userEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", { name: "Block" }),
    );

  it("blocks an address only after confirming what that means", async () => {
    show();
    await fillBlock(" 203.0.113.9 ");
    expect(screen.getByRole("dialog")).toHaveTextContent(
      /for 1 hour.*you will be cut off/,
    );
    expect(block).not.toHaveBeenCalled();
    await confirmBlock();
    expect(block).toHaveBeenCalledWith("203.0.113.9", "scanning us", 3600);
    expect(screen.getByLabelText("Address or network")).toHaveValue("");
  });

  it("keeps what was typed when the host refuses", async () => {
    block.mockRejectedValue(new Error("refused"));
    show();
    await fillBlock("10.0.0.1");
    await confirmBlock();
    expect(await screen.findByRole("alert")).toHaveTextContent("Not blocked");
    expect(screen.getByLabelText("Address or network")).toHaveValue("10.0.0.1");
  });

  it.each([
    ["to people who cannot act", "operator", {}],
    ["when the host cannot be reached", "admin", { available: false }],
    ["in a dry run", "admin", { dry_run: true }],
  ])("offers no block %s", async (_when, role, target) => {
    list.mockResolvedValue(overview([FROZEN], target));
    show(role);
    await screen.findByText("python frozen");
    expect(screen.queryByLabelText("Address or network")).toBeNull();
  });

  it("shows state but no controls to people who cannot act", async () => {
    show("security_analyst");
    expect(await screen.findByText("python frozen")).toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("says so when the host cannot be reached", async () => {
    list.mockResolvedValue(overview([], { available: false }));
    show();
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "cannot act on this host",
    );
  });

  it("surfaces an undo that keeps failing", async () => {
    list.mockResolvedValue(
      overview([
        { ...FROZEN, state: "revert_failed", reason: "socket missing" },
      ]),
    );
    show();
    expect(
      await screen.findByText(/being retried: socket missing/),
    ).toBeInTheDocument();
  });

  it.each([
    [{ not_stopped: [43, 44] }, "Partly frozen: 2 processes still running."],
    [{ not_stopped: [43] }, "Partly frozen: 1 process still running."],
    [{ incomplete: "growing" }, /was still starting new processes/],
    [{ incomplete: "exited" }, /ended while it was being frozen/],
    [{ incomplete: "timeout" }, /not enough time to check everything/],
    [
      { not_stopped: [43], incomplete: "timeout" },
      "Partly frozen: 1 process still running. There was not enough time to check everything.",
    ],
  ])("warns when a freeze missed something: %o", async (missed, warning) => {
    list.mockResolvedValue(
      overview([{ ...FROZEN, state: "partial", ...missed }]),
    );
    show();
    expect(await screen.findByRole("alert")).toHaveTextContent(warning);
    expect(screen.getByText("python partly frozen")).toBeInTheDocument();
    // It is in force, and can be ended like any other.
    expect(
      screen.getByRole("button", { name: "Release now" }),
    ).toBeInTheDocument();
  });

  it("does not present an outage as nothing contained", async () => {
    list.mockRejectedValue(new Error("down"));
    show();
    expect(await screen.findByRole("alert")).toHaveTextContent(/unknown/);
    expect(screen.queryByText("Nothing is contained.")).not.toBeInTheDocument();
  });
});
