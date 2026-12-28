/** Explicit contracts for the Rust application service command surface. */
export type Severity = "critical" | "high" | "medium" | "low" | "info";
export const severities: Severity[] = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
];
export interface EventSummary {
  id: number;
  timestamp: number | null;
  ingestedAt: number;
  severity: Severity;
  source: string;
  eventType: string | null;
  host: string | null;
  user: string | null;
  sourceIp: string | null;
  destinationIp: string | null;
  message: string;
  importJobId: string;
}
export interface EventDetail extends EventSummary {
  evtx?: {
    sourceName: string;
    sourceSha256: string | null;
    sourceModifiedAt: number | null;
    fileOffset: string;
    parser: string;
    frameHex: string;
  };
  raw: string;
  fields: unknown;
  recordNumber: number;
  fingerprint: string;
}
export interface EventQuery {
  query: string;
  severity: Severity[];
  source: string | null;
  from: number | null;
  to: number | null;
  cursor: number | null;
  limit: number;
  direction: "asc" | "desc";
}
export interface EventPage {
  items: EventSummary[];
  nextCursor: number | null;
  total: number;
}
export interface DashboardFilter {
  from: number | null;
  to: number | null;
  severity: Severity[];
  source: string | null;
}
export interface SeverityCount {
  severity: Severity;
  count: number;
}
export interface SourceCount {
  source: string;
  count: number;
}
export interface DatabaseStatus {
  healthy: boolean;
  journalMode: string;
  schemaVersion: number;
  databaseBytes: number;
}
export interface DatabaseJob {
  id: string;
  kind: "backup" | "restore" | "workspace_backup" | "workspace_restore";
  status: "pending" | "running" | "completed" | "cancelled" | "failed";
  processed: number;
  total: number;
  error: string | null;
}
export interface Dashboard {
  totalEvents: number;
  totalImports: number;
  uniqueHosts: number;
  severityCounts: SeverityCount[];
  timeline: { timestamp: number; count: number }[];
  recentEvents: EventSummary[];
  sources: SourceCount[];
  database: DatabaseStatus;
}
export const importFormats = [
  "json",
  "jsonl",
  "csv",
  "tsv",
  "syslog",
  "xml",
  "evtx",
  "text",
] as const;
export type ImportFormat = (typeof importFormats)[number];
export type MappingField =
  | "timestamp"
  | "severity"
  | "source"
  | "eventType"
  | "host"
  | "user"
  | "sourceIp"
  | "destinationIp"
  | "message";
export type FieldMapping = Record<MappingField, string | null>;
export interface ImportOptions {
  format: ImportFormat | null;
  mapping: FieldMapping;
  deduplicate: boolean;
  batchSize: number;
}
export type ImportStatus =
  | "pending"
  | "running"
  | "completed"
  | "completed_with_errors"
  | "cancelled"
  | "failed";
export interface ImportJob {
  sourceSha256: string | null;
  sourceModifiedAt: number | null;
  id: string;
  name: string;
  format: ImportFormat;
  status: ImportStatus;
  processed: number;
  imported: number;
  duplicates: number;
  failed: number;
  bytesRead: number;
  totalBytes: number;
  startedAt: number;
  finishedAt: number | null;
  error: string | null;
}
export interface ImportRecordError {
  recordNumber: number;
  message: string;
  rawExcerpt: string;
}
export interface ImportPreview {
  format: ImportFormat;
  fields: string[];
  records: unknown[];
  errors: string[];
  mapping: FieldMapping;
}
export interface FileSelection {
  id: string;
  name: string;
  size: number;
}
export interface ExportResult {
  exported: number;
  cancelled: boolean;
}

export const emptyMapping: FieldMapping = {
  timestamp: null,
  severity: null,
  source: null,
  eventType: null,
  host: null,
  user: null,
  sourceIp: null,
  destinationIp: null,
  message: null,
};
export const defaultImportOptions: ImportOptions = {
  format: null,
  mapping: emptyMapping,
  deduplicate: true,
  batchSize: 250,
};
export const defaultEventQuery: EventQuery = {
  query: "",
  severity: [],
  source: null,
  from: null,
  to: null,
  cursor: null,
  limit: 100,
  direction: "desc",
};
export const defaultDashboardFilter: DashboardFilter = {
  from: null,
  to: null,
  severity: [],
  source: null,
};
