import { Filter, X } from "lucide-react";
import type {
  DashboardFilter,
  SourceCount,
  Severity,
} from "../types/contracts";
import { severities } from "../types/contracts";
import { fromLocalInput, toLocalInput } from "../lib/utils";
import { Button } from "./ui/button";
export function FilterBar({
  value,
  onChange,
  sources,
}: {
  value: DashboardFilter;
  onChange: (value: DashboardFilter) => void;
  sources: SourceCount[];
}) {
  const selected = value.severity[0] ?? "";
  return (
    <div className="filter-bar scope-filters">
      <span className="filter-label">
        <Filter size={15} /> Filters
      </span>
      <label>
        <span className="sr-only">Severity filter</span>
        <select
          value={selected}
          onChange={(e) =>
            onChange({
              ...value,
              severity: e.target.value ? [e.target.value as Severity] : [],
            })
          }
        >
          <option value="">All severities</option>
          {severities.map((s) => (
            <option key={s} value={s}>
              {s.charAt(0).toUpperCase() + s.slice(1)}
            </option>
          ))}
        </select>
      </label>
      <label>
        <span className="sr-only">Source filter</span>
        <select
          value={value.source ?? ""}
          onChange={(e) =>
            onChange({ ...value, source: e.target.value || null })
          }
        >
          <option value="">All sources</option>
          {value.source &&
            !sources.some((source) => source.source === value.source) && (
              <option value={value.source}>{value.source}</option>
            )}
          {sources.map((s) => (
            <option key={s.source} value={s.source}>
              {s.source}
            </option>
          ))}
        </select>
      </label>
      <label className="date-filter">
        <span>From</span>
        <input
          aria-label="From date"
          type="datetime-local"
          value={toLocalInput(value.from)}
          onChange={(e) =>
            onChange({ ...value, from: fromLocalInput(e.target.value) })
          }
        />
      </label>
      <label className="date-filter">
        <span>To</span>
        <input
          aria-label="To date"
          type="datetime-local"
          value={toLocalInput(value.to)}
          onChange={(e) =>
            onChange({ ...value, to: fromLocalInput(e.target.value) })
          }
        />
      </label>
      <Button
        size="icon"
        variant="ghost"
        aria-label="Clear filters"
        title="Clear filters"
        onClick={() =>
          onChange({ from: null, to: null, source: null, severity: [] })
        }
      >
        <X size={16} />
      </Button>
      {value.from !== null && value.to !== null && value.from > value.to && (
        <span className="field-error">From must be before To.</span>
      )}
    </div>
  );
}
