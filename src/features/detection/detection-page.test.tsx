import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import DetectionPage from "./detection-page";

const api = vi.hoisted(() => ({
  detectionOverview: vi.fn(),
  analysisStatus: vi.fn(),
  startAnalysis: vi.fn(),
  cancelAnalysis: vi.fn(),
  alerts: vi.fn(),
  rules: vi.fn(),
  saveRule: vi.fn(),
}));
vi.mock("../../services/ipc", async (original) => ({
  ...(await original<typeof import("../../services/ipc")>()),
  api,
}));
function show() {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>
        <DetectionPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return userEvent.setup();
}
describe("deterministic detection", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    api.detectionOverview.mockResolvedValue({
      totalAlerts: 0,
      criticalAlerts: 0,
      highAlerts: 0,
      mediumAlerts: 0,
      uniqueIocs: 0,
    });
    api.alerts.mockResolvedValue({ items: [], total: 0, nextCursor: null });
    api.analysisStatus.mockResolvedValue(null);
    api.rules.mockResolvedValue({ items: [], nextCursor: null });
  });
  it("sends filters and a separate Event Explorer reanalysis scope", async () => {
    const user = show();
    await screen.findByText("No matching records");
    await user.selectOptions(screen.getByLabelText("Alert severity"), "high");
    await user.selectOptions(screen.getByLabelText("Review filter"), "triage");
    await user.type(screen.getByLabelText("Alert search"), "audit");
    await user.click(screen.getByRole("button", { name: "Search alerts" }));
    expect(api.alerts).toHaveBeenLastCalledWith({
      query: "audit",
      severity: "high",
      status: "triage",
      limit: 25,
      cursor: null,
    });
    api.startAnalysis.mockResolvedValue({
      id: "scan",
      finishedAt: null,
      status: "running",
      processed: 10,
      total: 30,
    });
    await user.type(screen.getByLabelText("Reanalysis"), "severity=high");
    await user.click(screen.getByText("Scan matching events"));
    expect(api.startAnalysis).toHaveBeenCalledWith(
      expect.objectContaining({ query: "severity=high", cursor: null }),
    );
    expect(await screen.findByRole("progressbar")).toHaveValue(10);
    await user.click(screen.getByText("Cancel scan"));
    await waitFor(() =>
      expect(api.cancelAnalysis).toHaveBeenCalledWith(
        "scan",
        expect.anything(),
      ),
    );
  });
  it("keeps invalid rule drafts visible and reports server validation errors", async () => {
    const user = show();
    await user.click(await screen.findByText("Detection rules"));
    await user.click(await screen.findByText("New rule"));
    const editor = screen.getByLabelText("Rule JSON");
    await user.click(editor);
    await user.paste("invalid input");
    await user.click(screen.getByText("Save version 1"));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "valid rule JSON",
    );
    expect(api.saveRule).not.toHaveBeenCalled();
    await user.clear(editor);
    await user.paste('{"version":1}');
    api.saveRule.mockRejectedValue(new Error("Invalid rule structure"));
    await user.click(screen.getByText("Save version 1"));
    await waitFor(() =>
      expect(screen.getByRole("alert")).toHaveTextContent(
        "Invalid rule structure",
      ),
    );
    expect(editor).toHaveValue('{"version":1}');
  });
});
