import type { ReactNode } from "react";
import { ArrowUpRight } from "lucide-react";
import { formatNumber } from "../../lib/utils";
export function MetricCard({
  label,
  value,
  note,
  icon,
  onClick,
}: {
  label: string;
  value: number;
  note: string;
  icon: ReactNode;
  onClick: () => void;
}) {
  return (
    <button className="metric-card" onClick={onClick}>
      <div className="metric-top">
        <span>{label}</span>
        {icon}
      </div>
      <strong>{formatNumber(value)}</strong>
      <div className="metric-bottom">
        <span>{note}</span>
        <ArrowUpRight size={15} />
      </div>
    </button>
  );
}
