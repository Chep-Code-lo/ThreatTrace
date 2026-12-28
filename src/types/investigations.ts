import type { Severity } from "./contracts";
export const caseStatuses = [
  "new",
  "triage",
  "investigating",
  "analysis_complete",
  "resolved",
  "archived",
] as const;
export type CaseStatus = (typeof caseStatuses)[number];
export const artifactKinds = ["event", "alert", "ioc", "evidence"] as const;
export type ArtifactKind = (typeof artifactKinds)[number];
export interface CaseInput {
  title: string;
  description: string;
  severity: Severity;
  status: CaseStatus;
  assignedAnalyst: string;
  tags: string[];
  findings: string;
  conclusion: string;
  recommendations: string;
}
export interface Investigation extends CaseInput {
  id: string;
  createdAt: number;
  updatedAt: number;
}
export type CaseSummary = Pick<
  Investigation,
  "id" | "title" | "status" | "severity" | "updatedAt" | "assignedAnalyst"
>;
export interface CaseQuery {
  query: string;
  status: CaseStatus | null;
  severity: Severity | null;
  cursor: string | null;
  limit: number;
}
export interface CasePage {
  items: CaseSummary[];
  nextCursor: string | null;
  total: number;
}
export interface NoteInput {
  investigationId: string;
  analyst: string;
  text: string;
}
export interface AnalystNote extends NoteInput {
  id: string;
  createdAt: number;
}
export interface ArtifactLink {
  investigationId: string;
  kind: ArtifactKind;
  artifactId: string;
  actor: string;
}
export interface ArtifactReference {
  id: string;
  kind: ArtifactKind;
  attachedAt: number;
}
export interface TimelineEntry {
  id: string;
  timestamp: number | null;
  kind: ArtifactKind | "note" | "investigation";
  title: string;
  referenceId: string;
}
export interface CaseDetail {
  investigation: Investigation;
  artifacts: ArtifactReference[];
  notes: AnalystNote[];
  timeline: TimelineEntry[];
  artifactsTotal: number;
  notesTotal: number;
}
export interface ActivityPage {
  items: {
    id: number;
    timestamp: number;
    action: string;
    actor: string | null;
    status: string | null;
    artifactId: string | null;
    kind: string | null;
  }[];
  nextCursor: number | null;
}
