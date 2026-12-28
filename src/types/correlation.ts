import type { EventSummary, EventQuery, DatabaseJob } from "./contracts";
export const correlationFields = [
  "host",
  "user",
  "process_id",
  "parent_process_id",
  "source_ip",
  "destination_ip",
  "ioc",
  "event_type",
  "rule_match",
] as const;
export type CorrelationField = (typeof correlationFields)[number];
export interface CorrelationRequest {
  scope: EventQuery;
  fields: CorrelationField[];
  sequence: string[];
  windowMs: number;
  maxEvents: number;
}
export interface CorrelationGroup {
  id: string;
  relationship: string;
  value: string;
  eventIds: number[];
  firstSeen: number;
  lastSeen: number;
  hypothesis: boolean;
}
export interface CorrelationPage {
  request: CorrelationRequest;
  result: {
    groups: CorrelationGroup[];
    eventsExamined: number;
    totalMatchingEvents: number;
    truncated: boolean;
    limitations: string[];
  };
  groupCount: number;
  timeline: EventSummary[];
  timelineCount: number;
}
export interface CorrelationJob extends Omit<DatabaseJob, "kind"> {
  kind: "correlation";
  finishedAt: number | null;
}
export interface CorrelationPageRequest {
  jobId: string;
  groupOffset: number;
  timelineOffset: number;
  group: string | null;
}
