import { beforeEach, describe, expect, it, vi } from "vitest";
import { Profiler } from "react";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import EventsPage from "./events-page";
const mocked = vi.hoisted(() => ({
  events: vi.fn(),
  sources: vi.fn(),
  event: vi.fn(),
  exportEvents: vi.fn(),
}));
vi.mock("../../services/ipc", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../services/ipc")>()),
  api: mocked,
}));
describe("event filtering", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocked.sources.mockResolvedValue([]);
    mocked.events.mockResolvedValue({ items: [], nextCursor: null, total: 0 });
  });
  it("preserves a dashboard scope and sends submitted query text through IPC", async () => {
    const commit = vi.fn();
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <MemoryRouter initialEntries={["/events?severity=high&source=sysmon"]}>
          <Profiler id="explorer" onRender={commit}>
            <EventsPage />
          </Profiler>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    await screen.findByText("No matching records");
    expect(mocked.events).toHaveBeenCalledWith(
      expect.objectContaining({
        severity: ["high"],
        source: "sysmon",
        limit: 100,
        cursor: null,
      }),
    );
    const user = userEvent.setup();
    commit.mockClear();
    await user.type(
      screen.getByLabelText("Search query"),
      'host="server-01" AND id>100',
    );
    expect(mocked.events).toHaveBeenCalledTimes(1);
    expect(commit).not.toHaveBeenCalled();
    await user.keyboard("{Enter}");
    await waitFor(() =>
      expect(mocked.events).toHaveBeenCalledWith(
        expect.objectContaining({
          query: 'host="server-01" AND id>100',
          source: "sysmon",
          severity: ["high"],
        }),
      ),
    );
    expect(screen.getByLabelText("Search query")).toHaveFocus();
  });
  it("shows a backend query validation error", async () => {
    mocked.events.mockRejectedValue(new Error("Unknown query field: password"));
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <MemoryRouter>
          <EventsPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Unknown query field: password",
    );
  });
});
