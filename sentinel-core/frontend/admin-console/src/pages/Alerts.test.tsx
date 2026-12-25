import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { AxiosError, type AxiosResponse } from "axios";
import { Alerts } from "./Alerts";
import type { NodeAlert } from "../services/alerts";
import { useAuthStore } from "../store/authStore";
import type { User } from "../types";

const expected = vi.hoisted(() => ({
  list: vi.fn(),
  add: vi.fn(),
  end: vi.fn(),
}));
vi.mock("../services/expected", () => ({ expectedApi: expected }));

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
  command: null,
  kind: "ab".repeat(16),
  triage_text: null,
  status: "new",
  changed_by: null,
  changed_at: null,
  chain: null,
  could_be_expected: null,
  ...over,
});

beforeEach(() => {
  expected.list.mockResolvedValue({ data: { entries: [] } });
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
    expect(screen.getByText("Page 2 of 3")).toBeInTheDocument();
    await userEvent.selectOptions(screen.getByLabelText("Severity"), "high");
    await userEvent.selectOptions(screen.getByLabelText("Status"), "new");
    await waitFor(() =>
      expect(list).toHaveBeenLastCalledWith({
        severity: "high",
        status: "new",
        limit: 25,
        offset: 0,
        grouped: true,
      }),
    );
  });

  it("shows repeats as one, handles them as one, and can show each", async () => {
    const latest = alert({
      command: "nc -h",
      times: 57,
      first_at: "2026-12-25T08:00:00Z",
      commands: 3,
    });
    list.mockResolvedValue(page([latest]));
    show();
    const row = await screen.findByRole("listitem");
    expect(within(row).getByText("nc -h")).toBeVisible();
    expect(row).toHaveTextContent(
      /latest of 57 since .*, with 3 different commands\. Show each to handle/,
    );
    // Not before what differs has been on screen.
    expect(within(row).queryByRole("button", { name: /Resolve/ })).toBeNull();

    list.mockResolvedValue(page([alert(), alert({ id: 8 })]));
    await userEvent.click(screen.getByRole("button", { name: "Show each" }));
    await waitFor(() =>
      expect(list).toHaveBeenLastCalledWith(
        expect.objectContaining({
          kind: latest.kind,
          status: "new",
          offset: 0,
        }),
      ),
    );
    expect(list.mock.lastCall![0]).not.toHaveProperty("grouped");
    await userEvent.click(
      screen.getByRole("button", { name: "Resolve all 57" }),
    );
    expect(change).toHaveBeenCalledWith(9, "resolve", "new");
    await waitFor(() =>
      expect(list).toHaveBeenLastCalledWith(
        expect.objectContaining({ grouped: true }),
      ),
    );
  });

  it("handles repeats of one command where they are", async () => {
    list.mockResolvedValue(
      page([
        alert({
          status: "acknowledged",
          times: 4,
          first_at: "2026-12-25T08:00:00Z",
          commands: 1,
        }),
      ]),
    );
    show();
    await userEvent.click(
      await screen.findByRole("button", { name: "Resolve all 4" }),
    );
    expect(change).toHaveBeenCalledWith(9, "resolve", "acknowledged");
  });

  it.each([
    ["Acknowledge", "acknowledge"],
    ["Resolve", "resolve"],
  ])("%s saves the decision and reloads", async (name, verb) => {
    show();
    await userEvent.click(await screen.findByRole("button", { name }));
    expect(change).toHaveBeenCalledWith(9, verb, undefined);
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

describe("expected activity", () => {
  const found = { path: "/tmp/build/", uid: 1000 };
  const entry = {
    id: 7,
    ...found,
    reason: "nightly build",
    created_by: "ana",
    created_at: "2026-12-25T10:00:00Z",
    ends_at: "2027-01-25T10:00:00Z",
    times_used: 3,
    last_used_at: "2026-12-25T11:00:00Z",
  };
  const as = (role: string) =>
    useAuthStore.setState({ user: { username: "ana", role } as User });

  beforeEach(() => {
    as("admin");
    expected.list.mockResolvedValue({ data: { entries: [] } });
    expected.add.mockReset().mockResolvedValue({ data: { id: 7 } });
    expected.end.mockReset().mockResolvedValue({});
  });

  it("lets an admin say so, with where it ran filled in", async () => {
    list.mockResolvedValue(page([alert({ could_be_expected: found })]));
    show();
    const user = userEvent.setup();
    await user.click(await screen.findByText("This is expected…"));
    expect(screen.getByLabelText("Directory")).toHaveValue("/tmp/build/");
    await user.type(screen.getByLabelText(/Reason/), "nightly build");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(expected.add).toHaveBeenCalledWith({
      ...found,
      reason: "nightly build",
      days: 30,
    });
    await waitFor(() =>
      expect(screen.queryByLabelText("Directory")).toBeNull(),
    );
  });

  it("shows why it was refused and keeps what was typed", async () => {
    expected.add.mockRejectedValue(refusal(400, "path must name a directory"));
    list.mockResolvedValue(page([alert({ could_be_expected: found })]));
    show();
    const user = userEvent.setup();
    await user.click(await screen.findByText("This is expected…"));
    await user.type(screen.getByLabelText(/Reason/), "nightly build");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Not saved: path must name a directory",
    );
    expect(screen.getByLabelText(/Reason/)).toHaveValue("nightly build");
  });

  it("is not offered for other findings, nor to anyone but an admin", async () => {
    list.mockResolvedValue(page([alert()]));
    const { unmount } = show();
    await screen.findByText("Resolve");
    expect(screen.queryByText("This is expected…")).toBeNull();
    unmount();
    as("operator");
    expected.list.mockResolvedValue({ data: { entries: [entry] } });
    list.mockResolvedValue(page([alert({ could_be_expected: found })]));
    show();
    expect(await screen.findByText(/nightly build/)).toBeVisible();
    expect(screen.queryByText("This is expected…")).toBeNull();
    expect(screen.queryByText("Alert again")).toBeNull();
  });

  it("lists what is in force and can end it", async () => {
    expected.list.mockResolvedValue({ data: { entries: [entry] } });
    list.mockResolvedValue(page([]));
    show();
    expect(await screen.findByText(/Used 3 times/)).toBeVisible();
    await userEvent.click(
      screen.getByRole("button", { name: "Alert again on /tmp/build/" }),
    );
    expect(expected.end.mock.calls[0][0]).toBe(7);
  });
});
