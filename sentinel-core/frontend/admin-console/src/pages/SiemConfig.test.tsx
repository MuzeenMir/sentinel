import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { SiemConfig } from "./SiemConfig";
import { useAuthStore } from "../store/authStore";

const calls = vi.hoisted(() => ({
  list: vi.fn(),
  add: vi.fn(),
  remove: vi.fn(),
  test: vi.fn(),
}));
vi.mock("../services/integrations", async (original) => ({
  ...(await original<typeof import("../services/integrations")>()),
  integrationsApi: calls,
}));

const CHAT = {
  id: "i1",
  name: "Team chat",
  type: "slack",
  min_severity: "high",
  destination: "hooks.slack.com",
  last_success: null,
  last_error: null,
  last_error_at: null,
  refused: 0,
  last_refused: null,
  reduced: 0,
  last_reduced: null,
  pending: 0,
};
const listed = (...integrations: object[]) => ({ data: { integrations } });

function show(role = "admin") {
  useAuthStore.setState({ user: { id: 1, username: "a", role } as never });
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={client}>
      <SiemConfig />
    </QueryClientProvider>,
  );
}

it("says so when stored integrations cannot be read", async () => {
  calls.list.mockResolvedValue({ data: { integrations: [], unreadable: 2 } });
  show();
  expect(await screen.findByRole("alert")).toHaveTextContent(
    "2 stored integrations cannot be read",
  );
});

beforeEach(() => {
  vi.clearAllMocks();
  calls.list.mockResolvedValue(listed(CHAT));
  calls.add.mockResolvedValue({ data: {} });
  calls.remove.mockResolvedValue({ data: {} });
});

describe("SiemConfig", () => {
  it("adds one with its severity and the defaults shown", async () => {
    show();
    await userEvent.selectOptions(
      await screen.findByLabelText("Type"),
      "syslog",
    );
    await userEvent.type(screen.getByLabelText("Name"), "logs");
    await userEvent.type(screen.getByLabelText("Server"), "log.example.com");
    await userEvent.selectOptions(
      screen.getByLabelText("Send alerts of"),
      "medium",
    );
    await userEvent.click(screen.getByRole("button", { name: "Add" }));
    expect(calls.add).toHaveBeenCalledWith({
      type: "syslog",
      name: "logs",
      min_severity: "medium",
      host: "log.example.com",
      protocol: "tcp",
      port: "",
    });
  });

  it("asks before removing", async () => {
    show();
    await userEvent.click(
      await screen.findByRole("button", { name: "Remove" }),
    );
    expect(calls.remove).not.toHaveBeenCalled();
    await userEvent.click(
      within(screen.getByRole("dialog")).getByRole("button", {
        name: "Remove",
      }),
    );
    expect(calls.remove).toHaveBeenCalledWith("i1");
  });

  it("shows what a test found, good or bad", async () => {
    calls.test.mockResolvedValue({
      data: { success: false, message: "it could not be reached" },
    });
    show();
    await userEvent.click(await screen.findByRole("button", { name: "Test" }));
    expect(await screen.findByRole("status")).toHaveTextContent(
      "Test failed: it could not be reached.",
    );
    expect(calls.test).toHaveBeenCalledWith("i1");
  });

  it("says when alerts are stuck or were skipped", async () => {
    calls.list.mockResolvedValue(
      listed({
        ...CHAT,
        last_error: "it could not be reached",
        pending: 3,
        refused: 1,
        last_refused: "12",
        reduced: 2,
        last_reduced: "9",
      }),
    );
    show();
    expect(
      await screen.findByText(/Sending fails: it could not be reached/),
    ).toHaveTextContent("3 alerts waiting. It is being retried.");
    expect(screen.getByText(/refused 1 alert, last 12/)).toBeInTheDocument();
    expect(screen.getByText(/took 2 alerts only/)).toBeInTheDocument();
  });

  it("does not take an unknown count for none waiting", async () => {
    calls.list.mockResolvedValue(listed({ ...CHAT, pending: null }));
    show();
    expect(await screen.findByText(/waiting alerts is unknown/)).toBeVisible();
  });

  it("lets others look but not change anything", async () => {
    show("viewer");
    expect(await screen.findByText("Team chat")).toBeInTheDocument();
    expect(screen.queryByRole("button")).not.toBeInTheDocument();
  });
});
