import { ArrowUpRight } from "lucide-react";
import { formatNumber } from "../../lib/utils";
export function MetricCard({
  label,
  value,
  tone,
  onClick,
}: {
  label: string;
  value: number;
  tone?: "critical" | "high";
  onClick: () => void;
}) {
  return (
    <button className="metric-card" onClick={onClick}>
      <span className="metric-top">
        {tone && <span className={"metric-dot " + tone} aria-hidden="true" />}
        {label}
      </span>
      <strong>{formatNumber(value)}</strong>
      <ArrowUpRight size={17} aria-hidden="true" />
    </button>
  );
}
