import type { DatabaseJob, EventQuery } from "./contracts";

export const reportKinds = {
  overview: "Event summary",
  detection: "Alert summary",
  ioc: "IOC inventory",
  investigation: "Investigation",
  incident: "Incident summary",
  timeline: "Investigation timeline",
  evidence_inventory: "Evidence inventory",
  evidence: "Evidence custody",
  attack: "ATT&CK coverage",
} as const;
export type ReportKind = keyof typeof reportKinds;
export type ReportFormat = "json" | "csv" | "html" | "pdf";
export interface ReportRequest {
  kind: ReportKind;
  format: ReportFormat;
  title: string;
  analyst: string;
  scope: EventQuery;
  investigationId: string | null;
  evidenceId: string | null;
  maxRecords: number;
  draft: null;
}
export interface ReportDocument {
  title: string;
  kind: ReportKind;
  analyst: string;
  version: number;
  generatedAt: number;
  scope: EventQuery;
  sections: {
    title: string;
    rows: { label: string; value: string; reference: string | null }[];
  }[];
  limitations: string[];
}
export interface ReportJob extends Omit<DatabaseJob, "kind"> {
  kind: "report";
  name: string;
  result: string | null;
  startedAt: number;
  finishedAt: number | null;
}
