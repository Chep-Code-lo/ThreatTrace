import type { DatabaseJob, EventDetail, Severity } from "./contracts";
export type RuleCondition =
  | { op: "all" | "any"; conditions: RuleCondition[] }
  | { op: "not"; condition: RuleCondition }
  | { op: "field"; field: string; operator: string; value: string }
  | { op: "malicious_ioc"; hash_only: boolean };
export interface RuleDefinition {
  id: string;
  name: string;
  description: string;
  enabled: boolean;
  severity: Severity;
  confidence: number;
  logSource: string | null;
  condition: RuleCondition;
  aggregation: { groupBy: string; threshold: number; windowMs: number } | null;
  tags: string[];
  attack: string[];
  references: string[];
  version: number;
}
export interface RuleRecord extends RuleDefinition {
  executions: number;
  matches: number;
  elapsedMicros: number;
  updatedAt: number;
}
export interface RulePage {
  items: RuleRecord[];
  nextCursor: string | null;
}
export interface VersionPage {
  items: { definition: RuleDefinition; createdAt: number }[];
  nextCursor: number | null;
}
export const statuses = [
  "new",
  "triage",
  "resolved",
  "false_positive",
] as const;
export type ReviewStatus = (typeof statuses)[number];
export interface AlertUpdate {
  id: number;
  status: ReviewStatus;
  notes: string;
}
export interface Alert extends AlertUpdate {
  eventId: number;
  ruleId: string;
  ruleVersion: number;
  title: string;
  description: string;
  severity: Severity;
  confidence: number;
  evidenceEventIds: number[];
  createdAt: number;
}
export interface AlertDetail {
  alert: Alert;
  event: EventDetail;
  rule: RuleDefinition;
  iocs: { id: number; kind: string; value: string; verdict: string }[];
  relatedInvestigations: string[];
}
export interface AlertQuery {
  query: string;
  severity: Severity | null;
  status: ReviewStatus | null;
  cursor: number | null;
  limit: number;
}
export interface AlertPage {
  items: Alert[];
  nextCursor: number | null;
  total: number;
}
export interface DetectionOverview {
  totalAlerts: number;
  criticalAlerts: number;
  highAlerts: number;
  mediumAlerts: number;
  lowAlerts: number;
  uniqueIocs: number;
  activeInvestigations: number;
}
export interface AnalysisJob extends Omit<DatabaseJob, "kind"> {
  kind: "analysis";
  id: string;
  finishedAt: number | null;
  result: string | null;
}
