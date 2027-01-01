import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { ActionReach } from "./ActionReach";
import type { Reach } from "../services/containment";

const mockPreview = vi.fn();
vi.mock("../services/containment", async (original) => ({
  ...(await original<typeof import("../services/containment")>()),
  containmentApi: { preview: (...args: unknown[]) => mockPreview(...args) },
}));

async function shown(reach: Partial<Reach> | Error) {
  if (reach instanceof Error) mockPreview.mockRejectedValue(reach);
  else mockPreview.mockResolvedValue({ data: { refused: null, ...reach } });
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ActionReach intended={{ address: "203.0.113.9" }} />
    </QueryClientProvider>,
  );
  const region = screen.getByRole("region", { name: /what this affects/i });
  expect(region).toHaveTextContent(/checking/i);
  await vi.waitFor(() => expect(region).not.toHaveTextContent(/checking/i));
  return region;
}

describe("ActionReach", () => {
  it("names what a freeze pauses and the ports that fall silent", async () => {
    const region = await shown({
      kind: "process",
      process_count: 4,
      programs: [
        { name: "nginx", count: 3 },
        { name: "sh", count: 1 },
      ],
      ports: [{ protocol: "tcp", port: 80 }],
      ports_unclear: false,
    });
    expect(region).toHaveTextContent("Pauses 4 processes: nginx (3) and sh.");
    expect(region).toHaveTextContent("Nothing will answer on port 80 (tcp)");
    expect(region).not.toHaveTextContent(/cannot be seen/i);
  });

  it("does not claim that no port is served if that cannot be seen", async () => {
    const region = await shown({
      kind: "process",
      process_count: 1,
      programs: [{ name: "sleep", count: 1 }],
      ports: [],
      ports_unclear: true,
    });
    expect(region).toHaveTextContent("Pauses 1 process: sleep.");
    expect(region).toHaveTextContent(
      "They may serve a port. That cannot be seen from here.",
    );
    expect(region).not.toHaveTextContent(/none of them/i);
  });

  it("warns before cutting off someone connected over SSH", async () => {
    const region = await shown({
      kind: "address",
      connection_count: 3,
      connections: [
        { incoming: true, port: 22, count: 1 },
        { incoming: false, port: 443, count: 2 },
      ],
    });
    expect(region).toHaveTextContent(
      "Cuts 3 open connections: 1 incoming on port 22 and 2 outgoing to port 443.",
    );
    expect(region).toHaveTextContent(/make sure it is not you/i);
  });

  it("tells beforehand that the host will refuse", async () => {
    const region = await shown({ refused: "the process has already exited" });
    expect(region).toHaveTextContent(
      "The host will refuse this: the process has already exited.",
    );
  });

  it("never shows a failed lookup as no effect", async () => {
    const region = await shown(new Error("network"));
    expect(region).toHaveTextContent(/is not known/i);
    expect(region).not.toHaveTextContent(/no connection/i);
  });

  it("says when there may be more", async () => {
    const region = await shown({
      kind: "address",
      connection_count: 0,
      connections: [],
      incomplete: true,
    });
    expect(region).toHaveTextContent(/there may be more/i);
  });
});
