import { ArrowRight, ArrowUpRight, Database } from "lucide-react";
import {
  Area,
  AreaChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import {
  severities,
  type Dashboard,
  type Severity,
} from "../../types/contracts";
import { formatBytes, formatNumber, formatTime } from "../../lib/utils";
import { Button } from "../../components/ui/button";
import { EmptyState } from "../../components/states";
import { SeverityBadge } from "../../components/severity-badge";
const colors: Record<Severity, string> = {
  critical: "#ef4444",
  high: "#f97316",
  medium: "#f59e0b",
  low: "#38bdf8",
  info: "#8fa3ba",
};
export function ActivityPanel({
  timeline,
  total,
}: {
  timeline: Dashboard["timeline"];
  total: number;
}) {
  return (
    <section className="panel">
      <div className="panel-heading">
        <div>
          <h2>Event activity</h2>
          <p>Event timestamps · UTC buckets</p>
        </div>
        <span className="small-label">{formatNumber(total)} EVENTS</span>
      </div>
      {timeline.length ? (
        <div className="chart">
          <ResponsiveContainer width="100%" height={240}>
            <AreaChart data={timeline}>
              <defs>
                <linearGradient id="eventGradient" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#38bdf8" stopOpacity={0.26} />
                  <stop offset="100%" stopColor="#38bdf8" stopOpacity={0} />
                </linearGradient>
              </defs>
              <CartesianGrid
                stroke="#26364d"
                strokeDasharray="3 4"
                vertical={false}
              />
              <XAxis
                dataKey="timestamp"
                tickFormatter={(value) =>
                  new Date(Number(value)).toLocaleDateString(undefined, {
                    month: "short",
                    day: "numeric",
                  })
                }
                tick={{ fill: "#8fa3ba", fontSize: 11 }}
                tickLine={false}
                axisLine={false}
                minTickGap={40}
              />
              <YAxis
                allowDecimals={false}
                width={40}
                tick={{ fill: "#8fa3ba", fontSize: 11 }}
                tickLine={false}
                axisLine={false}
              />
              <Tooltip
                labelFormatter={(value) => formatTime(Number(value))}
                contentStyle={{
                  background: "#18263b",
                  border: "1px solid #26364d",
                  borderRadius: 8,
                  color: "#e5edf7",
                }}
              />
              <Area
                type="monotone"
                dataKey="count"
                name="Events"
                stroke="#38bdf8"
                strokeWidth={2}
                fill="url(#eventGradient)"
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      ) : (
        <EmptyState
          title="No timestamped events"
          description="Events with unknown timestamps are searchable but do not appear on this timeline."
        />
      )}
    </section>
  );
}
export function SeverityPanel({
  counts,
  total,
  onExplore,
}: {
  counts: Dashboard["severityCounts"];
  total: number;
  onExplore: (severity: Severity) => void;
}) {
  return (
    <section className="panel">
      <div className="panel-heading">
        <div>
          <h2>Severity distribution</h2>
          <p>As recorded in the imported logs</p>
        </div>
      </div>
      {total > 0 && (
        <div className="severity-chart">
          <ResponsiveContainer width="100%" height={155}>
            <PieChart>
              <Pie
                data={counts}
                dataKey="count"
                nameKey="severity"
                innerRadius={48}
                outerRadius={65}
                paddingAngle={2}
                stroke="none"
              >
                {counts.map((item) => (
                  <Cell key={item.severity} fill={colors[item.severity]} />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{
                  background: "#18263b",
                  border: "1px solid #26364d",
                  borderRadius: 8,
                }}
              />
            </PieChart>
          </ResponsiveContainer>
        </div>
      )}
      <div className="severity-legend">
        {severities.map((severity) => (
          <button key={severity} onClick={() => onExplore(severity)}>
            <span>
              <i style={{ background: colors[severity] }} />
              {severity}
            </span>
            <strong>
              {formatNumber(
                counts.find((item) => item.severity === severity)?.count ?? 0,
              )}
            </strong>
          </button>
        ))}
      </div>
    </section>
  );
}
export function RecentEventsPanel({
  events,
  onViewAll,
  onSelect,
}: {
  events: Dashboard["recentEvents"];
  onViewAll: () => void;
  onSelect: (id: number) => void;
}) {
  return (
    <section className="panel">
      <div className="panel-heading">
        <div>
          <h2>Recent events</h2>
          <p>Most recently ingested records</p>
        </div>
        <Button size="sm" variant="ghost" onClick={onViewAll}>
          View all
          <ArrowRight size={14} />
        </Button>
      </div>
      {events.length ? (
        <div className="recent-list">
          {events.map((event) => (
            <button
              key={event.id}
              className="recent-event"
              onClick={() => onSelect(event.id)}
            >
              <SeverityBadge severity={event.severity} />
              <div>
                <strong>
                  {event.message || event.eventType || "Event record"}
                </strong>
                <span>
                  {event.host ?? "Unknown host"} · {event.source}
                </span>
              </div>
              <time>{formatTime(event.timestamp)}</time>
              <ArrowUpRight size={14} />
            </button>
          ))}
        </div>
      ) : (
        <EmptyState
          title="No events in this scope"
          description="Import logs or adjust your filters to begin exploring."
        />
      )}
    </section>
  );
}
export function WorkspacePanel({
  database,
  imports,
  sources,
  onExploreSource,
}: {
  database: Dashboard["database"];
  imports: number;
  sources: Dashboard["sources"];
  onExploreSource: (source: string) => void;
}) {
  return (
    <section className="panel">
      <div className="panel-heading">
        <div>
          <h2>Workspace status</h2>
          <p>Local persistence and import activity</p>
        </div>
        <Database size={18} className="text-primary" />
      </div>
      <dl className="status-list">
        <div>
          <dt>Database</dt>
          <dd>
            <span
              className={database.healthy ? "status-dot" : "status-dot danger"}
            />
            {database.healthy ? "Healthy" : "Needs attention"}
          </dd>
        </div>
        <div>
          <dt>Journal mode</dt>
          <dd>{database.journalMode.toUpperCase()}</dd>
        </div>
        <div>
          <dt>Storage used</dt>
          <dd>{formatBytes(database.databaseBytes)}</dd>
        </div>
        <div>
          <dt>Import jobs</dt>
          <dd>{formatNumber(imports)}</dd>
        </div>
        <div>
          <dt>Schema version</dt>
          <dd>{database.schemaVersion}</dd>
        </div>
      </dl>
      <div className="source-list">
        <span className="small-label">TOP SOURCES</span>
        {sources.length ? (
          sources.slice(0, 5).map((source) => (
            <button
              key={source.source}
              onClick={() => onExploreSource(source.source)}
            >
              <span>{source.source}</span>
              <strong>{formatNumber(source.count)}</strong>
            </button>
          ))
        ) : (
          <p className="muted">Sources appear after import.</p>
        )}
      </div>
    </section>
  );
}
