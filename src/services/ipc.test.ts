import { beforeEach, describe, expect, it, vi } from "vitest";
const bridge = vi.hoisted(() => ({
  invoke: vi.fn(),
  isTauri: vi.fn(() => true),
}));
vi.mock("@tauri-apps/api/core", () => bridge);
import { api, errorMessage } from "./ipc";
import { defaultEventQuery } from "../types/contracts";
describe("typed local IPC", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    bridge.isTauri.mockReturnValue(true);
  });
  it("sends bounded event requests to the explicit command", async () => {
    bridge.invoke.mockResolvedValue({ items: [], nextCursor: null, total: 0 });
    await api.events(defaultEventQuery);
    expect(bridge.invoke).toHaveBeenCalledWith("query_events", {
      request: defaultEventQuery,
    });
    expect(defaultEventQuery.limit).toBeLessThanOrEqual(100);
  });
  it("preserves structured validation messages", async () => {
    bridge.invoke.mockRejectedValue({
      code: "validation",
      message: "Unknown query field",
    });
    await expect(api.events(defaultEventQuery)).rejects.toThrow(
      "Unknown query field",
    );
  });
  it("passes opaque backup selections, confirmation and job IDs through named commands", async () => {
    bridge.invoke.mockResolvedValue(null);
    await api.backupDatabase();
    await api.selectDatabaseBackup();
    await api.restoreDatabase("selection-id", true);
    await api.databaseJob();
    await api.cancelDatabaseJob("job-id");
    expect(bridge.invoke.mock.calls).toEqual([
      ["backup_database", undefined],
      ["select_database_backup", undefined],
      ["restore_database", { selectionId: "selection-id", confirmed: true }],
      ["get_database_job", undefined],
      ["cancel_database_job", { jobId: "job-id" }],
    ]);
  });
  it("requires desktop mode without substituting statistics", async () => {
    bridge.isTauri.mockReturnValue(false);
    await expect(api.databaseStatus()).rejects.toThrow("desktop application");
    expect(bridge.invoke).not.toHaveBeenCalled();
  });
  it("provides a readable fallback for unknown errors", () => {
    expect(errorMessage({})).toBe("The operation failed. Please retry.");
  });
});
