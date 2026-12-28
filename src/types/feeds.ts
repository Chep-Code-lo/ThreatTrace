import type { DatabaseJob } from "./contracts";
export type FeedKind = "local_csv" | "local_json" | "stix";
export interface Feed {
  id: string;
  name: string;
  kind: FeedKind;
  status: string;
  records: number;
  lastSyncedAt: number | null;
  error: string | null;
}
export interface FeedError {
  recordNumber: number;
  message: string;
}
export interface FeedJob extends Omit<DatabaseJob, "kind"> {
  kind: "feed";
  name: string;
  result: string | null;
  finishedAt: number | null;
}
