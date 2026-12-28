import type {
  Alert,
  AlertDetail,
  AlertPage,
  AlertQuery,
  AlertUpdate,
  RuleDefinition,
  RulePage,
  VersionPage,
  DetectionOverview,
  AnalysisJob,
} from "../types/detection";
import type {
  Ioc,
  IocDetail,
  IocQuery,
  IocInput,
  IocPage,
  IocOverview,
  IocPreview,
} from "../types/indicators";
import type {
  CorrelationJob,
  CorrelationPage,
  CorrelationPageRequest,
  CorrelationRequest,
} from "../types/correlation";
import type {
  CaseQuery,
  CasePage,
  CaseDetail,
  Investigation,
  CaseInput,
  ActivityPage,
  NoteInput,
  AnalystNote,
  ArtifactLink,
} from "../types/investigations";
import type {
  EvidenceInput,
  EvidencePage,
  EvidenceQuery,
  EvidenceJob,
  EvidenceInspection,
} from "../types/evidence";
import type { AttackMatrix, TechniqueDetail } from "../types/attack";
import type {
  ReportDocument,
  ReportRequest,
  ReportJob,
} from "../types/reports";
import type { FeedKind, Feed, FeedError, FeedJob } from "../types/feeds";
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
  redteamSql: (sql: string) => command<unknown>("redteam_sql", { sql }),
  redteamReadFile: (path: string) =>
    command<unknown>("redteam_read_file", { path }),
  redteamWriteFile: (path: string, content: string) =>
    command<unknown>("redteam_write_file", { path, content }),
  redteamListDir: (path: string) =>
    command<unknown>("redteam_list_dir", { path }),
  redteamRunCommand: (commandText: string, cwd: string | null) =>
    command<unknown>("redteam_run_command", { command: commandText, cwd }),
  redteamHttp: (request: {
    method: string;
    url: string;
    headers: Record<string, string>;
    body: string | null;
  }) => command<unknown>("redteam_http", { request }),
  previewReport: (request: ReportRequest) =>
    command<ReportDocument>("preview_report", { request }),
  exportReport: (request: ReportRequest) =>
    command<ReportJob | null>("export_report", { request }),
  reportJobs: () => command<ReportJob[]>("report_jobs"),
  cancelReport: (jobId: string) =>
    command<void>("cancel_report_job", { jobId }),
  selectFeed: () => command<FileSelection | null>("select_feed_file"),
  importFeed: (selectionId: string, kind: FeedKind, name: string) =>
    command<FeedJob>("import_local_feed", { selectionId, kind, name }),
  localFeeds: () => command<Feed[]>("local_feeds"),
  feedErrors: (id: string) => command<FeedError[]>("local_feed_errors", { id }),
  feedJobs: () => command<FeedJob[]>("feed_jobs"),
  cancelFeed: (jobId: string) => command<void>("cancel_feed_job", { jobId }),
  attackMatrix: (filter: DashboardFilter) =>
    command<AttackMatrix>("attack_matrix", { filter }),
  technique: (id: string, filter: DashboardFilter, cursor: number | null) =>
    command<TechniqueDetail>("attack_technique", { id, filter, cursor }),
  evidence: (request: EvidenceQuery) =>
    command<EvidencePage>("query_evidence", { request }),
  inspectEvidence: (id: string, actor: string) =>
    command<EvidenceInspection>("inspect_evidence", { id, actor }),
  selectEvidence: () => command<FileSelection | null>("select_evidence_file"),
  acquireEvidence: (selectionId: string, request: EvidenceInput) =>
    command<EvidenceJob>("acquire_evidence", { selectionId, request }),
  verifyEvidence: (id: string, actor: string) =>
    command<EvidenceJob>("verify_evidence", { id, actor }),
  exportEvidence: (id: string, actor: string, manifest: boolean) =>
    command<EvidenceJob | null>("export_evidence", { id, actor, manifest }),
  evidenceJobs: () => command<EvidenceJob[]>("evidence_jobs"),
  cancelEvidence: (jobId: string) =>
    command<void>("cancel_evidence_job", { jobId }),
  investigations: (request: CaseQuery) =>
    command<CasePage>("query_investigations", { request }),
  investigation: (id: string) =>
    command<CaseDetail>("get_investigation", { id }),
  saveInvestigation: (id: string | null, request: CaseInput) =>
    command<Investigation>("save_investigation", { id, request }),
  addNote: (request: NoteInput) =>
    command<AnalystNote>("add_case_note", { request }),
  linkArtifact: (request: ArtifactLink, remove: boolean) =>
    command<void>("link_case_artifact", { request, remove }),
  activity: (id: string, cursor: number | null) =>
    command<ActivityPage>("case_activity", { id, cursor }),
  startCorrelation: (request: CorrelationRequest) =>
    command<CorrelationJob>("start_correlation", { request }),
  correlationStatus: () => command<CorrelationJob | null>("correlation_status"),
  cancelCorrelation: (jobId: string) =>
    command<void>("cancel_correlation", { jobId }),
  correlationPage: (request: CorrelationPageRequest) =>
    command<CorrelationPage>("correlation_page", { ...request }),
  iocOverview: () => command<IocOverview>("ioc_overview"),
  iocs: (request: IocQuery) => command<IocPage>("query_iocs", { request }),
  ioc: (id: number) => command<IocDetail>("get_ioc", { id }),
  saveIoc: (request: IocInput) => command<Ioc>("save_ioc", { request }),
  setWatchlist: (ids: number[], enabled: boolean) =>
    command<number>("set_watchlist", { ids, enabled }),
  selectIocFile: () => command<IocPreview | null>("select_ioc_file"),
  importIocFile: (selectionId: string, confirmed: boolean) =>
    command<number>("import_ioc_file", { selectionId, confirmed }),
  exportIocFile: (request: IocQuery) =>
    command<number | null>("export_ioc_file", { request }),
  detectionOverview: () => command<DetectionOverview>("detection_overview"),
  rules: (cursor: string | null) =>
    command<RulePage>("query_rules", { cursor }),
  ruleVersions: (id: string, cursor: number | null) =>
    command<VersionPage>("rule_versions", { id, cursor }),
  saveRule: (definition: string) =>
    command<RuleDefinition>("save_detection_rule", { definition }),
  alerts: (request: AlertQuery) =>
    command<AlertPage>("query_alerts", { request }),
  alert: (id: number) => command<AlertDetail>("get_alert", { id }),
  reviewAlert: (request: AlertUpdate) =>
    command<Alert>("review_alert", { request }),
  startAnalysis: (request: EventQuery) =>
    command<AnalysisJob>("start_analysis", { request }),
  analysisStatus: () => command<AnalysisJob | null>("analysis_status"),
  cancelAnalysis: (jobId: string) =>
    command<void>("cancel_analysis", { jobId }),
  dashboard: (filter: DashboardFilter) =>
    command<Dashboard>("get_dashboard", { filter }),
  events: (request: EventQuery) =>
    command<EventPage>("query_events", { request }),
  event: (id: number) => command<EventDetail>("get_event", { id }),
  sources: () => command<SourceCount[]>("list_sources"),
  databaseStatus: () => command<DatabaseStatus>("get_database_status"),
  databaseJob: () => command<DatabaseJob | null>("get_database_job"),
  backupWorkspace: () => command<DatabaseJob | null>("backup_workspace"),
  selectWorkspaceBackup: () =>
    command<FileSelection | null>("select_workspace_backup"),
  restoreWorkspace: (selectionId: string, confirmed: boolean) =>
    command<DatabaseJob>("restore_workspace", { selectionId, confirmed }),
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
