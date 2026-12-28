import type { EventSummary, FileSelection } from "./contracts";
import type { Alert } from "./detection";

export const kinds = [
  "ipv4",
  "ipv6",
  "domain",
  "url",
  "email",
  "md5",
  "sha1",
  "sha256",
  "file_path",
] as const;
export const verdicts = [
  "unknown",
  "needs_review",
  "suspicious",
  "malicious",
  "benign",
] as const;
export type Kind = (typeof kinds)[number];
export type Verdict = (typeof verdicts)[number];
export interface IocInput {
  kind: Kind;
  value: string;
  verdict: Verdict;
  reputation: string;
  confidence: number;
  source: string;
  tags: string[];
  watchlist: boolean;
}
export interface Ioc extends Omit<IocInput, "source"> {
  id: number;
  firstSeen: number;
  lastSeen: number;
}
export interface IocDetail {
  ioc: Ioc;
  sources: { source: string; observedAt: number }[];
  events: EventSummary[];
  alerts: Alert[];
  investigations: string[];
}
export interface IocQuery {
  query: string;
  kind: Kind | null;
  verdict: Verdict | null;
  watchlist: boolean | null;
  limit: number;
  cursor: number | null;
}
export interface IocPage {
  items: Ioc[];
  total: number;
  nextCursor: number | null;
}
export interface IocOverview {
  total: number;
  watchlist: number;
  malicious: number;
  suspicious: number;
  needsReview: number;
}
export interface IocPreview {
  file: FileSelection;
  rows: number;
}
