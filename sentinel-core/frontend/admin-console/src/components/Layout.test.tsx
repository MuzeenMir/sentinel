import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { expect, it, vi } from "vitest";
import { useAuthStore } from "../store/authStore";
import type { User } from "../types";
import { Layout } from "./Layout";

vi.mock("../services/nodeServices", () => ({
  useOptionalServices: () => ({
    isLoading: false,
    isMissing: () => true,
    version: "2.5.0",
  }),
}));

function menuFor(role: string) {
  useAuthStore.setState({ user: { username: "u", role } as User });
  render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter>
        <Layout>page</Layout>
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return screen
    .getAllByRole("link")
    .map((link) => link.textContent)
    .filter(Boolean);
}

it.each([
  ["auditor", ["Dashboard", "Audit Log", "Ledger Verify", "MFA Setup"]],
  ["viewer", ["Dashboard", "Ledger Verify", "MFA Setup"]],
])("shows a %s only the pages the server answers", (role, pages) => {
  expect(menuFor(role)).toEqual(pages);
});

it("shows an operator what a responder needs, but not the audit log", () => {
  const menu = menuFor("operator");
  expect(menu).toContain("Alerts");
  expect(menu).toContain("Containment");
  expect(menu).not.toContain("Users");
  expect(menu).not.toContain("Audit Log");
});

it("says which version this is", () => {
  menuFor("viewer");
  expect(screen.getByText("Version 2.5.0")).toBeVisible();
});
