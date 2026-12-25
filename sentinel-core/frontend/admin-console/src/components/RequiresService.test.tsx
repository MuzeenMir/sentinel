import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { api } from "../services/api";
import { useAuthStore } from "../store/authStore";
import type { User } from "../types";
import { Layout } from "./Layout";
import { RequiresService } from "./RequiresService";

const show = () =>
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter initialEntries={["/hids"]}>
        <Layout>
          <RequiresService service="hids-agent" page="HIDS">
            <p>the page</p>
          </RequiresService>
        </Layout>
      </MemoryRouter>
    </QueryClientProvider>,
  );

beforeEach(() =>
  useAuthStore.setState({ user: { username: "u", role: "admin" } as User }),
);
afterEach(() => vi.restoreAllMocks());

describe("optional services", () => {
  it("leaves out what is not installed and explains a direct visit", async () => {
    vi.spyOn(api, "get").mockResolvedValue({
      data: {
        services: {
          "hids-agent": "not_installed",
          "compliance-engine": "running",
        },
      },
    });
    show();
    expect(
      await screen.findByText(/not part of this installation/),
    ).toBeVisible();
    expect(screen.queryByText("the page")).not.toBeInTheDocument();
    expect(screen.queryByRole("link", { name: "HIDS" })).toBeNull();
    expect(screen.getByRole("link", { name: "Compliance" })).toBeVisible();
    expect(screen.getByRole("link", { name: "Containment" })).toBeVisible();
  });

  it.each([
    ["a service is broken", { "hids-agent": "not_responding" }],
    ["the answer is missing", undefined],
  ])("hides nothing when %s", async (_, services) => {
    vi.spyOn(api, "get").mockResolvedValue({ data: { services } });
    show();
    expect(await screen.findByText("the page")).toBeVisible();
    expect(screen.getByRole("link", { name: "HIDS" })).toBeVisible();
  });
});
