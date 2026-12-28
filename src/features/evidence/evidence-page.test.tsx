import { beforeEach, it, expect, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import EvidencePage from "./evidence-page";
const api = vi.hoisted(() => ({
  evidence: vi.fn(),
  evidenceJobs: vi.fn(),
  cancelEvidence: vi.fn(),
  inspectEvidence: vi.fn(),
  acquireEvidence: vi.fn(),
  selectEvidence: vi.fn(),
  verifyEvidence: vi.fn(),
  exportEvidence: vi.fn(),
}));
vi.mock("../../services/ipc", async (original) => ({
  ...(await original<typeof import("../../services/ipc")>()),
  api,
}));
function show(entry: string) {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter initialEntries={[entry]}>
        <EvidencePage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return userEvent.setup();
}
beforeEach(() => {
  vi.resetAllMocks();
  api.evidence.mockResolvedValue({ items: [], nextCursor: null, total: 0 });
  api.evidenceJobs.mockResolvedValue([]);
});
it("requires source attribution before acquisition and passes only the single-use grant", async () => {
  api.selectEvidence.mockResolvedValue({
    id: "grant",
    name: "fixture.bin",
    size: 42,
  });
  api.acquireEvidence.mockRejectedValue(new Error("File changed"));
  const user = show("/evidence?case=case-id");
  await user.click(screen.getByText("Select evidence"));
  await screen.findByText(/fixture.bin/);
  expect(screen.getByText("Copy and hash")).toBeDisabled();
  await user.type(screen.getByLabelText("Acquiring analyst"), "Examiner");
  await user.type(screen.getByLabelText("Evidence source"), "Test image");
  await user.click(screen.getByText("Copy and hash"));
  expect(await screen.findByText("File changed")).toBeVisible();
  expect(api.acquireEvidence).toHaveBeenCalledWith("grant", {
    source: "Test image",
    description: "",
    actor: "Examiner",
    investigationId: "case-id",
  });
});
it("requires an analyst for inspection and prevents a copy of missing evidence", async () => {
  api.inspectEvidence.mockResolvedValue({
    cases: ["case-id"],
    availability: "missing",
    detail: {
      evidence: {
        originalFilename: "fixture.bin",
        id: "evidence-id",
        sha256: "a".repeat(64),
        size: 42,
        source: "Test image",
        integrity: null,
        lastVerifiedAt: null,
        importedAt: 1,
      },
      custody: [],
      custodyTotal: 0,
    },
  });
  const user = show("/evidence?id=evidence-id");
  expect(api.inspectEvidence).not.toHaveBeenCalled();
  await user.type(screen.getByLabelText("Reviewing analyst"), "Examiner");
  await user.click(screen.getByText("Inspect evidence"));
  await waitFor(() =>
    expect(api.inspectEvidence).toHaveBeenCalledWith("evidence-id", "Examiner"),
  );
  expect(await screen.findByText("Managed file · missing")).toBeVisible();
  expect(screen.getByText("Export verified copy")).toBeDisabled();
  expect(screen.getByText("Export manifest")).toBeEnabled();
  expect(screen.getByText("Case case-id")).toHaveAttribute(
    "href",
    "/investigations?id=case-id",
  );
});
