import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { AxiosError, type AxiosResponse } from "axios";
import { Alerts } from "./Alerts";
import type { NodeAlert } from "../services/alerts";

const list = vi.fn();
const change = vi.fn();
vi.mock("../services/alerts", () => ({
  alertsApi: {
    list: (...args: unknown[]) => list(...args),
    change: (...args: unknown[]) => change(...args),
  },
}));

const alert = (over: Partial<NodeAlert> = {}): NodeAlert => ({
  id: 9,
  created_at: "2026-12-25T10:00:00Z",
  severity: "high",
  comm: "nc",
  hostname: "web-01",
  summary: "offensive tool 'nc'",
  triage_text: null,
  status: "new",
  changed_by: null,
  changed_at: null,
  chain: null,
  ...over,
});

const page = (alerts: NodeAlert[], total = alerts.length) => ({
  data: {
    alerts,
    total,
    by_status: { new: total, acknowledged: 0, resolved: 0 },
  },
});

const refusal = (status: number, error: string) =>
  new AxiosError("refused", undefined, undefined, undefined, {
    status,
    data: { error },
  } as AxiosResponse);

const show = () =>
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>
        <Alerts />
      </MemoryRouter>
    </QueryClientProvider>,
  );

beforeEach(() => {
  vi.clearAllMocks();
  list.mockResolvedValue(page([alert()]));
  change.mockResolvedValue({ data: {} });
});

describe("Alerts", () => {
  it("shows what ran, where, why it matters and its chain", async () => {
    list.mockResolvedValue(
      page([
        alert({
          triage_text: "A reverse shell [1].",
          chain: { chain_id: "c-1", title: "Discovery" },
        }),
      ]),
    );
    show();
    const row = await screen.findByRole("listitem");
    for (const text of ["high", "nc", "web-01", "offensive tool 'nc'"])
      expect(within(row).getByText(text)).toBeInTheDocument();
    expect(within(row).getByText("A reverse shell [1].")).toBeInTheDocument();
    expect(within(row).getByRole("link")).toHaveAttribute(
      "href",
      "/chains/c-1",
    );
  });

  it("offers no explanation or chain when there is none", async () => {
    show();
    const row = await screen.findByRole("listitem");
    expect(within(row).queryByText("Explanation")).not.toBeInTheDocument();
    expect(within(row).queryByRole("link")).not.toBeInTheDocument();
  });

  it("filters on the server and returns to the first page", async () => {
    list.mockResolvedValue(page([alert()], 60));
    show();
    await userEvent.click(await screen.findByRole("button", { name: "Older" }));
    await waitFor(() =>
      expect(list).toHaveBeenLastCalledWith(
        expect.objectContaining({ offset: 25 }),
      ),
    );
    expect(screen.getByText("Page 2 of 3, 60 alerts")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Severity"), "high");
    await userEvent.selectOptions(screen.getByLabelText("Status"), "new");
    await waitFor(() =>
      expect(list).toHaveBeenLastCalledWith({
        severity: "high",
        status: "new",
        limit: 25,
        offset: 0,
      }),
    );
  });

  it.each([
    ["Acknowledge", "acknowledge"],
    ["Resolve", "resolve"],
  ])("%s saves the decision and reloads", async (name, verb) => {
    show();
    await userEvent.click(await screen.findByRole("button", { name }));
    expect(change).toHaveBeenCalledWith(9, verb);
    await waitFor(() => expect(list).toHaveBeenCalledTimes(2));
  });

  it("shows who resolved an alert and offers nothing more", async () => {
    list.mockResolvedValue(
      page([alert({ status: "resolved", changed_by: "ana" })]),
    );
    show();
    expect(await screen.findByText("Resolved by ana")).toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });

  it("says so when a change was not saved", async () => {
    change.mockRejectedValue(refusal(409, "Alert is already resolved"));
    show();
    await userEvent.click(
      await screen.findByRole("button", { name: "Acknowledge" }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Not saved: Alert is already resolved",
    );
  });

  it("tells an empty node from a failure and from a refusal", async () => {
    list.mockResolvedValue(page([]));
    const { unmount } = show();
    expect(await screen.findByText(/No alerts have been raised/)).toBeVisible();
    unmount();

    list.mockRejectedValue(new Error("down"));
    const failed = show();
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "could not be loaded",
    );
    expect(screen.queryByText(/No alerts/)).not.toBeInTheDocument();
    failed.unmount();

    list.mockRejectedValue(refusal(403, "Insufficient permissions"));
    show();
    expect(await screen.findByRole("alert")).toHaveTextContent("Your role");
  });
});
