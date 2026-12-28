import { beforeEach, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import CorrelationPage from "./correlation-page";
const api = vi.hoisted(() => ({
  correlationStatus: vi.fn(),
  startCorrelation: vi.fn(),
  cancelCorrelation: vi.fn(),
  correlationPage: vi.fn(),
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
        <CorrelationPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return userEvent.setup();
}
beforeEach(() => {
  vi.resetAllMocks();
});
it("sends a scoped ordered sequence to a cancellable job", async () => {
  api.correlationStatus.mockResolvedValue(null);
  api.startCorrelation.mockResolvedValue({
    id: "run",
    status: "running",
    finishedAt: null,
    total: 9,
    processed: 3,
  });
  const user = show();
  await screen.findByText(/Run a scope/);
  await user.type(screen.getByLabelText("Event Explorer query"), "host=demo");
  await user.click(screen.getByText(/Ordered sequence/));
  await user.type(
    screen.getByLabelText(/One Explorer query/),
    "alpha{Enter}beta",
  );
  await user.click(screen.getByText("Run correlation"));
  await screen.findByRole("progressbar");
  expect(api.startCorrelation).toHaveBeenCalledWith(
    expect.objectContaining({
      scope: expect.objectContaining({ query: "host=demo" }),
      sequence: ["alpha", "beta"],
      windowMs: 300000,
      maxEvents: 500,
    }),
  );
  await user.click(screen.getByText("Cancel correlation"));
  await waitFor(() =>
    expect(api.cancelCorrelation).toHaveBeenCalledWith(
      "run",
      expect.anything(),
    ),
  );
});
it("distinguishes hypotheses from observations and requests a single group timeline", async () => {
  api.correlationStatus.mockResolvedValue({
    id: "run",
    status: "completed",
    finishedAt: 1,
    total: 3,
    processed: 3,
  });
  api.correlationPage.mockResolvedValue({
    request: {
      windowMs: 5000,
      scope: { query: "test" },
      fields: ["process_id"],
      sequence: [],
    },
    groupCount: 1,
    timelineCount: 3,
    timeline: [],
    result: {
      groups: [
        {
          id: "group",
          relationship: "possible_parent",
          value: "host:42",
          eventIds: [3, 5],
          hypothesis: true,
          firstSeen: 1,
          lastSeen: 2,
        },
      ],
      eventsExamined: 3,
      totalMatchingEvents: 10,
      truncated: true,
      limitations: [],
    },
  });
  const user = show();
  await screen.findByText(/Possible parent/);
  expect(screen.getByText(/Partial results/)).toBeVisible();
  expect(screen.getByText("#3")).toHaveAttribute("href", "/events?id=3");
  await user.click(screen.getByText("View 2 events"));
  await waitFor(() =>
    expect(api.correlationPage).toHaveBeenLastCalledWith({
      jobId: "run",
      group: "group",
      timelineOffset: 0,
      groupOffset: 0,
    }),
  );
});
