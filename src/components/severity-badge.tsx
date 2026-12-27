import type { Severity } from "../types/contracts";
export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span className={`severity severity-${severity}`}>
      <span aria-hidden="true" />
      {severity}
    </span>
  );
}
