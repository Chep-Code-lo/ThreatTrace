import { beforeEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { DatabaseBackups } from "./database-backups";
import { useDatabaseJobMonitor } from "../../hooks/use-database-job";
import type { DatabaseJob } from "../../types/contracts";

const api = vi.hoisted(() => ({
  databaseJob: vi.fn(),
  selectDatabaseBackup: vi.fn(),
  restoreDatabase: vi.fn(),
  backupDatabase: vi.fn(),
  cancelDatabaseJob: vi.fn(),
}));
vi.mock("../../services/ipc", async (importOriginal) => ({
  ...(await importOriginal<typeof import("../../services/ipc")>()),
  desktopAvailable: () => true,
  api,
}));

const job: DatabaseJob = {
  kind: "restore",
  id: "job-id",
  status: "running",
  processed: 32,
  total: 128,
  error: null,
};
function TestShell() {
  useDatabaseJobMonitor();
  return <DatabaseBackups />;
}
function setup() {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, staleTime: 5000 } },
  });
  client.setQueryData(["event", 3], { raw: "previous workspace" });
  render(
    <QueryClientProvider client={client}>
      <TestShell />
    </QueryClientProvider>,
  );
  return { user: userEvent.setup(), client };
}

describe("database maintenance", () => {
  beforeEach(() => {
    vi.resetAllMocks();
    api.databaseJob.mockResolvedValue(null);
    api.selectDatabaseBackup.mockResolvedValue({
      id: "selection-id",
      name: "workspace.ttbackup",
      size: 8192,
    });
  });

  it("only restores after explicit confirmation and clears old detail data on completion", async () => {
    const { user, client } = setup();
    const choose = screen.getByRole("button", { name: "Restore backup" });
    await waitFor(() => expect(choose).toBeEnabled());
    expect(screen.getByText(/database only/)).toHaveTextContent(
      "Original logs and managed evidence files are excluded.",
    );
    await user.click(screen.getByText("How to preserve managed evidence"));
    expect(
      screen.getByText(/Copy the matching evidence directory/),
    ).toBeVisible();
    await user.click(choose);
    expect(await screen.findByRole("dialog")).toHaveTextContent(
      "workspace.ttbackup",
    );
    expect(screen.getByRole("dialog")).toHaveTextContent(
      "Restoring does not copy or replace managed evidence files.",
    );
    expect(api.restoreDatabase).not.toHaveBeenCalled();
    await user.click(screen.getByRole("button", { name: "Cancel" }));
    expect(api.restoreDatabase).not.toHaveBeenCalled();
    await user.click(choose);
    api.restoreDatabase.mockResolvedValue(job);
    api.databaseJob.mockResolvedValue({ ...job, status: "completed" });
    await user.click(
      await screen.findByRole("button", { name: "Replace database" }),
    );
    expect(api.restoreDatabase).toHaveBeenCalledWith("selection-id", true);
    expect(await screen.findByRole("progressbar")).toHaveAttribute(
      "value",
      "32",
    );
    expect(choose).toBeDisabled();
    await screen.findByText(/Database restored/, {}, { timeout: 3000 });
    await waitFor(() =>
      expect(client.getQueryData(["event", 3])).toBeUndefined(),
    );
  });

  it("allows cancellation during a backup and never reports success on cancellation", async () => {
    const running = { ...job, kind: "backup" };
    api.databaseJob.mockResolvedValue(running);
    const { user } = setup();
    await user.click(
      await screen.findByRole("button", { name: "Cancel operation" }),
    );
    expect(api.cancelDatabaseJob).toHaveBeenCalledWith(
      job.id,
      expect.anything(),
    );
    api.databaseJob.mockResolvedValue({ ...running, status: "cancelled" });
    await screen.findByText("Backup cancelled.", {}, { timeout: 3000 });
    expect(
      screen.queryByText("Database backup saved."),
    ).not.toBeInTheDocument();
  });

  it("shows a validation failure without clearing the current workspace", async () => {
    api.databaseJob.mockResolvedValue({
      ...job,
      status: "failed",
      error: "Backup failed integrity checks.",
    });
    const { client } = setup();
    expect(await screen.findByRole("alert")).toHaveTextContent(
      "Backup failed integrity checks.",
    );
    expect(client.getQueryData(["event", 3])).toEqual({
      raw: "previous workspace",
    });
  });

  it("leaves the workspace alone when the native picker closes", async () => {
    api.selectDatabaseBackup.mockResolvedValue(null);
    const { user } = setup();
    const choose = screen.getByRole("button", { name: "Restore backup" });
    await waitFor(() => expect(choose).toBeEnabled());
    await user.click(choose);
    await waitFor(() => expect(api.selectDatabaseBackup).toHaveBeenCalled());
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(api.restoreDatabase).not.toHaveBeenCalled();
  });
});
