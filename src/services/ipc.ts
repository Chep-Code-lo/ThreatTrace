import { invoke, isTauri } from "@tauri-apps/api/core";
import type {
  Dashboard,
  DashboardFilter,
  DatabaseJob,
  DatabaseStatus,
  EventDetail,
  EventPage,
  EventQuery,
  ExportResult,
  FileSelection,
  ImportJob,
  ImportOptions,
  ImportPreview,
  ImportRecordError,
  SourceCount,
} from "../types/contracts";

export function desktopAvailable(): boolean {
  return isTauri();
}
export function errorMessage(error: unknown): string {
  if (error instanceof Error) return error.message;
  if (
    error &&
    typeof error === "object" &&
    "message" in error &&
    typeof error.message === "string"
  )
    return error.message;
  return typeof error === "string"
    ? error
    : "The operation failed. Please retry.";
}
async function command<T>(
  name: string,
  args?: Record<string, unknown>,
): Promise<T> {
  if (!desktopAvailable())
    throw new Error(
      "Open ThreatTrace as a desktop application to access the local database and import files. Run npm run tauri dev.",
    );
  try {
    return await invoke<T>(name, args);
  } catch (error) {
    throw new Error(errorMessage(error), { cause: error });
  }
}
export const api = {
  dashboard: (filter: DashboardFilter) =>
    command<Dashboard>("get_dashboard", { filter }),
  events: (request: EventQuery) =>
    command<EventPage>("query_events", { request }),
  event: (id: number) => command<EventDetail>("get_event", { id }),
  sources: () => command<SourceCount[]>("list_sources"),
  databaseStatus: () => command<DatabaseStatus>("get_database_status"),
  databaseJob: () => command<DatabaseJob | null>("get_database_job"),
  backupDatabase: () => command<DatabaseJob | null>("backup_database"),
  selectDatabaseBackup: () =>
    command<FileSelection | null>("select_database_backup"),
  restoreDatabase: (selectionId: string, confirmed: boolean) =>
    command<DatabaseJob>("restore_database", { selectionId, confirmed }),
  cancelDatabaseJob: (jobId: string) =>
    command<void>("cancel_database_job", { jobId }),
  selectFiles: () => command<FileSelection[]>("select_import_files"),
  previewImport: (selectionId: string, options: ImportOptions) =>
    command<ImportPreview>("preview_import", { selectionId, options }),
  startImport: (selectionId: string, options: ImportOptions) =>
    command<ImportJob>("start_import", { selectionId, options }),
  cancelImport: (jobId: string) => command<void>("cancel_import", { jobId }),
  importJobs: () => command<ImportJob[]>("list_import_jobs"),
  importErrors: (jobId: string) =>
    command<ImportRecordError[]>("list_import_errors", { jobId }),
  exportEvents: (request: EventQuery) =>
    command<ExportResult>("export_events", { request }),
  cancelExport: () => command<void>("cancel_export"),
};
