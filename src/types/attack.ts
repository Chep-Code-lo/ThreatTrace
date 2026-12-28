export interface Tactic {
  id: string;
  name: string;
  shortName: string;
}
export interface Technique {
  id: string;
  name: string;
  parentId: string | null;
  tactics: string[];
  mappedRules: number;
  enabledRules: number;
  observedAlerts: number;
  relatedEvents: number;
  relatedInvestigations: number;
}
export interface AttackMatrix {
  version: string;
  source: string;
  tactics: Tactic[];
  techniques: Technique[];
  totalMapped: number;
  totalObserved: number;
  limitations: string[];
}
export interface TechniqueDetail {
  description: string;
  references: string[];
  rules: {
    id: string;
    name: string;
    enabled: boolean;
    severity: string;
    version: number;
  }[];
  alerts: {
    id: number;
    title: string;
    severity: string;
    ruleId: string;
    ruleVersion: number;
    eventId: number;
  }[];
  cases: { id: string; title: string }[];
  nextCursor: number | null;
}
