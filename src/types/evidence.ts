import type { DatabaseJob } from "./contracts";
export interface EvidenceInput {
  actor: string;
  source: string;
  description: string;
  investigationId: string | null;
}
export interface Evidence {
  id: string;
  originalFilename: string;
  sha256: string;
  size: number;
  importedAt: number;
  lastVerifiedAt: number | null;
  integrity: boolean | null;
  source: string;
  description: string;
}
export interface EvidenceQuery {
  query: string;
  cursor: string | null;
  limit: number;
}
export interface EvidencePage {
  items: Evidence[];
  nextCursor: string | null;
  total: number;
}
export interface Custody {
  id: string;
  evidenceId: string;
  actor: string;
  operation: string;
  timestamp: number;
  details: string;
}
export interface EvidenceInspection {
  availability: "available" | "size_changed" | "missing" | "unverifiable";
  cases: string[];
  detail: { evidence: Evidence; custody: Custody[]; custodyTotal: number };
}
export interface EvidenceJob extends Omit<DatabaseJob, "kind"> {
  kind: "evidence" | "integrity" | "evidence_export";
  name: string;
  finishedAt: number | null;
  result: string | null;
  startedAt: number;
}
