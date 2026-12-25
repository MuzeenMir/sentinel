import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { Dashboard } from "./Dashboard";

const overview = vi.fn();
const chains = vi.fn();
const contained = vi.fn();
vi.mock("../services/chains", () => ({
  chainsApi: { overview: () => overview(), list: () => chains() },
}));
vi.mock("../services/containment", () => ({
  containmentApi: { list: () => contained() },
}));

vi.mock("recharts", async (original) => ({
  ...(await original<typeof import("recharts")>()),
  ResponsiveContainer: () => null, // jsdom has no layout to measure
}));

const node = (over: object = {}) => ({
  data: {
    last_event_at: "2026-12-24T10:00:00Z",
    seconds_since_event: 2,
    detector_seconds_behind: 0,
    chains_by_severity: { critical: 1, high: 2 },
    alerts_by_hour: [{ hour: new Date().toISOString(), alerts: 4 }],
    ...over,
  },
});

const show = () =>
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>
        <Dashboard />
      </MemoryRouter>
    </QueryClientProvider>,
  );

beforeEach(() => {
  overview.mockResolvedValue(node());
  chains.mockResolvedValue({ data: { chains: [] } });
  contained.mockResolvedValue({
    data: { actions: [{ state: "active" }, { state: "reverted" }] },
  });
});

describe("Dashboard", () => {
  it("shows this node's own figures", async () => {
    show();
    expect(await screen.findByRole("status")).toHaveTextContent("Watching");
    expect(screen.getByText("3")).toBeInTheDocument();
    expect(screen.getByText("4")).toBeInTheDocument();
    expect(await screen.findByText("1")).toBeInTheDocument();
  });

  it("shows no figure at all when none can be read", async () => {
    const down = () => Promise.reject(new Error("down"));
    overview.mockImplementation(down);
    chains.mockImplementation(down);
    contained.mockImplementation(down);
    show();
    expect(await screen.findByRole("alert")).toHaveTextContent("cannot tell");
    expect(screen.getAllByText("unknown")).toHaveLength(3);
  });

  it.each([
    [null, null, 0, "not being watched"],
    ["2026-12-24T09:00:00Z", 3600, 0, "may not be watched"],
    ["2026-12-24T09:00:00Z", 1, 600, "The detector is 10 minutes behind"],
  ])("warns when nobody is looking (%s)", async (last, silent, late, text) => {
    overview.mockResolvedValue(
      node({
        last_event_at: last,
        seconds_since_event: silent,
        detector_seconds_behind: late,
      }),
    );
    show();
    expect(await screen.findByRole("alert")).toHaveTextContent(text);
  });
});
