import { it, expect, vi, beforeEach } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import ReportsPage from "./reports-page";
const api = vi.hoisted(() => ({
  previewReport: vi.fn(),
  exportReport: vi.fn(),
  reportJobs: vi.fn(),
  cancelReport: vi.fn(),
  evidence: vi.fn(),
}));
vi.mock("../../services/ipc", async (original) => ({
  ...(await original<typeof import("../../services/ipc")>()),
  api,
}));
beforeEach(() => {
  vi.resetAllMocks();
  api.reportJobs.mockResolvedValue([]);
});
function setup() {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <ReportsPage />
    </QueryClientProvider>,
  );
  return userEvent.setup();
}
it("renders report values as text and discards the preview after scope changes", async () => {
  api.previewReport.mockResolvedValue({
    title: "Summary",
    analyst: "Analyst",
    generatedAt: 1,
    sections: [
      {
        title: "Events",
        rows: [{ label: "Record", value: "<img src=x>", reference: "event:1" }],
      },
    ],
    limitations: [],
  });
  const user = setup();
  await user.type(screen.getByLabelText("Event query"), "example");
  await user.click(screen.getByRole("button", { name: "Preview report" }));
  expect(await screen.findByText("<img src=x>")).toBeVisible();
  expect(screen.queryByRole("img")).toBeNull();
  expect(api.previewReport.mock.calls[0]?.[0].scope.query).toBe("example");
  await user.selectOptions(screen.getByLabelText("Report type"), "ioc");
  expect(screen.queryByText("<img src=x>")).toBeNull();
  api.exportReport.mockRejectedValue(new Error("Choose a new filename"));
  await user.click(screen.getByRole("button", { name: "Save report" }));
  expect(await screen.findByText("Choose a new filename")).toBeVisible();
  expect(api.exportReport.mock.calls[0]?.[0].scope.query).toBe("");
});
it("requires attributed custody access and supports cancellation of a running report", async () => {
  api.reportJobs.mockResolvedValue([
    {
      id: "job",
      name: "Inventory",
      startedAt: 1,
      finishedAt: null,
      status: "running",
    },
  ]);
  api.cancelReport.mockResolvedValue(undefined);
  api.evidence.mockResolvedValue({
    items: [{ id: "sample", originalFilename: "file.bin" }],
    nextCursor: null,
  });
  const user = setup();
  await user.click(await screen.findByText("Cancel report"));
  await waitFor(() => expect(api.cancelReport.mock.calls[0]?.[0]).toBe("job"));
  await user.selectOptions(screen.getByLabelText("Report type"), "evidence");
  await user.selectOptions(
    await screen.findByLabelText("Evidence record"),
    "sample",
  );
  expect(screen.getByText("Save report")).toBeDisabled();
  await user.type(screen.getByLabelText("Analyst (required)"), "Examiner");
  expect(screen.getByText("Save report")).toBeEnabled();
});
