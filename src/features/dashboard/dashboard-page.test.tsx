import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import DashboardPage from "./dashboard-page";
const mocked = vi.hoisted(() => ({ dashboard: vi.fn(), sources: vi.fn() }));
vi.mock("../../services/ipc", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../services/ipc")>()),
  api: mocked,
}));
describe("database-backed onboarding", () => {
  it("shows onboarding for an empty persisted workspace and opens imports", async () => {
    mocked.sources.mockResolvedValue([]);
    mocked.dashboard.mockResolvedValue({
      totalEvents: 0,
      totalImports: 0,
      uniqueHosts: 0,
      severityCounts: [],
      timeline: [],
      recentEvents: [],
      sources: [],
      database: {
        healthy: true,
        journalMode: "wal",
        schemaVersion: 1,
        databaseBytes: 4096,
      },
    });
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <Routes>
            <Route path="/" element={<DashboardPage />} />
            <Route path="/imports" element={<p>Import destination</p>} />
          </Routes>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(
      await screen.findByText("Start with your first log file"),
    ).toBeInTheDocument();
    expect(screen.getByText("No timestamped events")).toBeInTheDocument();
    await userEvent
      .setup()
      .click(screen.getByRole("button", { name: "Import files" }));
    expect(await screen.findByText("Import destination")).toBeInTheDocument();
  });
});
