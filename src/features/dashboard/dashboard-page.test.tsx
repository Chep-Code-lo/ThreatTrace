import { describe, expect, it, onTestFinished, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import DashboardPage from "./dashboard-page";
const mocked = vi.hoisted(() => ({ dashboard: vi.fn(), sources: vi.fn() }));
vi.mock("../../services/ipc", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../services/ipc")>()),
  api: mocked,
}));
function ExplorerDestination() {
  const { search } = useLocation();
  const filters = new URLSearchParams(search);
  return <p>{[filters.get("source"), filters.get("severity")].join(" / ")}</p>;
}
describe("workspace dashboard", () => {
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

  it.each([/^High severity events\s*2$/i, /^high\s*2$/i])(
    "opens the selected source in Event Explorer from %s",
    async (name) => {
      const user = userEvent.setup();
      // jsdom has no layout engine for the responsive chart.
      const bounds = vi
        .spyOn(HTMLElement.prototype, "getBoundingClientRect")
        .mockReturnValue(new DOMRect(0, 0, 240, 240));
      onTestFinished(() => bounds.mockRestore());
      const source = "Demo/Operational & Audit";
      const sources = [{ source, count: 2 }];
      mocked.sources.mockResolvedValue(sources);
      mocked.dashboard.mockResolvedValue({
        totalEvents: 2,
        totalImports: 1,
        uniqueHosts: 1,
        severityCounts: [{ severity: "high", count: 2 }],
        timeline: [],
        recentEvents: [],
        sources,
        database: {
          healthy: true,
          journalMode: "wal",
          schemaVersion: 9,
          databaseBytes: 4096,
        },
      });
      render(
        <QueryClientProvider client={new QueryClient()}>
          <MemoryRouter>
            <Routes>
              <Route path="/" element={<DashboardPage />} />
              <Route path="/events" element={<ExplorerDestination />} />
            </Routes>
          </MemoryRouter>
        </QueryClientProvider>,
      );
      await user.selectOptions(
        screen.getByRole("combobox", { name: "Source filter" }),
        await screen.findByRole("option", { name: source }),
      );
      await user.click(await screen.findByRole("button", { name }));
      expect(
        await screen.findByText("Demo/Operational & Audit / high"),
      ).toBeInTheDocument();
    },
  );
});
