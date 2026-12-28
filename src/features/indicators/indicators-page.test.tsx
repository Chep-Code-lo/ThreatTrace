import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import IndicatorsPage from "./indicators-page";
const api = vi.hoisted(() => ({
  iocOverview: vi.fn(),
  iocs: vi.fn(),
  selectIocFile: vi.fn(),
  importIocFile: vi.fn(),
  saveIoc: vi.fn(),
  ioc: vi.fn(),
  setWatchlist: vi.fn(),
  exportIocFile: vi.fn(),
}));
vi.mock("../../services/ipc", async (original) => ({
  ...(await original<typeof import("../../services/ipc")>()),
  api,
}));
function show(entry = "/indicators") {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter initialEntries={[entry]}>
        <IndicatorsPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return userEvent.setup();
}
describe("local indicator review", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    api.iocOverview.mockResolvedValue({
      total: 0,
      suspicious: 0,
      malicious: 0,
      needsReview: 0,
      watchlist: 0,
    });
    api.iocs.mockResolvedValue({ items: [], total: 0, nextCursor: null });
  });
  it("applies filters on the server and waits for explicit confirmation before import", async () => {
    api.selectIocFile.mockResolvedValue({
      file: { id: "grant", name: "safe.json", size: 100 },
      rows: 2,
    });
    api.importIocFile.mockResolvedValue(2);
    const user = show();
    await screen.findByText("No matching records");
    await user.selectOptions(screen.getByLabelText("Indicator type"), "domain");
    await user.selectOptions(screen.getByLabelText("Watchlist filter"), "true");
    await user.type(
      screen.getByLabelText("Indicator search"),
      "example.test{Enter}",
    );
    expect(api.iocs).toHaveBeenLastCalledWith({
      query: "example.test",
      kind: "domain",
      watchlist: true,
      verdict: null,
      cursor: null,
      limit: 25,
    });
    await user.click(screen.getByText("Import JSON"));
    await screen.findByText(/safe.json/);
    expect(api.importIocFile).not.toHaveBeenCalled();
    await user.click(screen.getByText("Confirm import"));
    await screen.findByText("Imported 2 source rows.");
    expect(api.importIocFile).toHaveBeenCalledWith("grant", true);
  });
  it("preserves attribution and links to the exact observation and alert", async () => {
    api.ioc.mockResolvedValue({
      ioc: {
        id: 2,
        kind: "domain",
        value: "example.test",
        confidence: 0,
        tags: ["original"],
        verdict: "unknown",
        reputation: "",
        watchlist: false,
        firstSeen: 1,
        lastSeen: 2,
      },
      sources: [{ source: "synthetic", observedAt: 2 }],
      events: [{ id: 42, source: "sample", timestamp: 2 }],
      alerts: [{ id: 6, title: "test alert", status: "new" }],
      investigations: [],
    });
    api.saveIoc.mockResolvedValue({ id: 2 });
    const user = show("/indicators?id=2");
    expect(await screen.findByText(/Event #42/)).toHaveAttribute(
      "href",
      "/events?id=42",
    );
    expect(screen.getByText(/Alert #6/)).toHaveAttribute(
      "href",
      "/detection?id=6",
    );
    await user.selectOptions(screen.getByLabelText("Local verdict"), "benign");
    await user.click(screen.getByLabelText("On watchlist"));
    await user.click(screen.getByText("Save indicator"));
    await waitFor(() =>
      expect(api.saveIoc).toHaveBeenCalledWith(
        expect.objectContaining({
          value: "example.test",
          verdict: "benign",
          source: "Local analyst",
          watchlist: true,
          tags: ["original"],
        }),
      ),
    );
  });
});
