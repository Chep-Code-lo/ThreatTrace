import { describe, expect, it, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { EventDetailPanel } from "./event-detail";
const mocked = vi.hoisted(() => ({ event: vi.fn() }));
vi.mock("../../services/ipc", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../services/ipc")>()),
  api: mocked,
}));
describe("untrusted event rendering", () => {
  it("separates rendered EVTX XML, exact bytes, and source provenance", async () => {
    mocked.event.mockResolvedValue({
      id: 8,
      timestamp: null,
      ingestedAt: 1,
      severity: "high",
      source: "Fixture",
      recordNumber: 2,
      fields: { EventRecordID: "9007199254740993" },
      evtx: {
        sourceName: "demo.evtx",
        sourceSha256: "a".repeat(64),
        sourceModifiedAt: null,
        fileOffset: "4608",
        parser: "evtx 0.18.0",
        frameHex: "2A2A0000",
      },
      raw: "<Event><img /></Event>",
    });
    const view = render(
      <QueryClientProvider client={new QueryClient()}>
        <EventDetailPanel id={8} onClose={() => {}} />
      </QueryClientProvider>,
    );
    const user = userEvent.setup();
    expect(await screen.findByText("demo.evtx")).toBeInTheDocument();
    expect(screen.getByText("a".repeat(64))).toBeInTheDocument();
    expect(screen.queryByText("Raw source")).toBeNull();
    await user.click(screen.getByRole("tab", { name: "Fields" }));
    expect(screen.getByText(/9007199254740993/)).toBeInTheDocument();
    await user.click(screen.getByRole("tab", { name: "Rendered XML" }));
    expect(screen.getByText("<Event><img /></Event>")).toBeInTheDocument();
    expect(view.baseElement.querySelector("img")).toBeNull();
    await user.click(screen.getByRole("tab", { name: "Binary frame" }));
    expect(screen.getByText("2A2A0000")).toBeInTheDocument();
  });
  it("renders imported HTML as text in overview and raw views", async () => {
    const untrusted = '<img src=x onerror="alert(1)">';
    mocked.event.mockResolvedValue({
      id: 1,
      timestamp: null,
      ingestedAt: 1,
      severity: "info",
      source: "unit-test.json",
      eventType: null,
      host: null,
      user: null,
      sourceIp: null,
      destinationIp: null,
      message: untrusted,
      importJobId: "unit-test",
      raw: untrusted,
      fields: { message: untrusted },
      recordNumber: 1,
      fingerprint: "0".repeat(64),
    });
    const view = render(
      <QueryClientProvider client={new QueryClient()}>
        <EventDetailPanel id={1} onClose={() => {}} />
      </QueryClientProvider>,
    );
    expect(await screen.findByText(untrusted)).toBeInTheDocument();
    expect(
      screen.getAllByText("Not provided", { selector: "dd" }).length,
    ).toBeGreaterThan(0);
    expect(view.baseElement.querySelector("img")).toBeNull();
    await userEvent
      .setup()
      .click(screen.getByRole("tab", { name: "Raw source" }));
    expect(
      screen.getByText(untrusted, { selector: "pre" }),
    ).toBeInTheDocument();
    expect(view.baseElement.querySelector("img")).toBeNull();
  });
});
