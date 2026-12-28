import { beforeEach, it, expect, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import CasesPage from "./cases-page";
const api = vi.hoisted(() => ({
  investigations: vi.fn(),
  investigation: vi.fn(),
  saveInvestigation: vi.fn(),
  addNote: vi.fn(),
  linkArtifact: vi.fn(),
  activity: vi.fn(),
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
        <CasesPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return userEvent.setup();
}
beforeEach(() => {
  vi.resetAllMocks();
  api.investigations.mockResolvedValue({
    total: 0,
    items: [],
    nextCursor: null,
  });
  api.investigation.mockResolvedValue({
    investigation: {
      id: "case",
      title: "Test case",
      assignedAnalyst: "Analyst",
      tags: [],
      severity: "low",
      status: "triage",
      updatedAt: 1,
    },
    notesTotal: 0,
    notes: [],
    artifactsTotal: 0,
    artifacts: [],
    timeline: [],
  });
});
it("requires an explicit action to attach a bookmarked event and reports an existing link", async () => {
  api.linkArtifact.mockRejectedValue(new Error("Already linked"));
  const user = show("/investigations?kind=event&item=42&id=case");
  const button = await screen.findByText("Link item");
  expect(api.linkArtifact).not.toHaveBeenCalled();
  await user.click(button);
  expect(await screen.findByText("Already linked")).toBeVisible();
  expect(api.linkArtifact).toHaveBeenCalledWith(
    {
      kind: "event",
      actor: "Analyst",
      artifactId: "42",
      investigationId: "case",
    },
    false,
  );
});
it("creates a case and records an attributed note without interpreting markup", async () => {
  api.saveInvestigation.mockResolvedValue({ id: "case" });
  api.addNote.mockResolvedValue({});
  const user = show("/investigations");
  await user.click(await screen.findByText("New case"));
  await user.type(screen.getByLabelText("Case title"), "Test case");
  await user.click(screen.getByText("Create case"));
  await waitFor(() =>
    expect(api.saveInvestigation).toHaveBeenCalledWith(
      null,
      expect.objectContaining({ title: "Test case", status: "new" }),
    ),
  );
  await user.click(await screen.findByText("Notes"));
  await user.type(screen.getByLabelText("Analyst note"), "<b>Test</b>");
  await user.click(screen.getByText("Add note"));
  await screen.findByText("Note recorded.");
  expect(api.addNote).toHaveBeenCalledWith({
    analyst: "Analyst",
    investigationId: "case",
    text: "<b>Test</b>",
  });
});
