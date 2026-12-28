import { ArrowRight, ChevronRight } from "lucide-react";
import {
  Bar,
  BarChart,
  LabelList,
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
  critical: "#ff777f",
  high: "#ffa063",
  medium: "#ebc05f",
  low: "#66b5ff",
  info: "#8a9eb7",
};
const dayLabel = new Intl.DateTimeFormat(undefined, {
  month: "short",
  day: "numeric",
  timeZone: "UTC",
});
const fullDate = new Intl.DateTimeFormat(undefined, {
  day: "numeric",
  month: "short",
  year: "numeric",
  timeZone: "UTC",
});
const compactCount = new Intl.NumberFormat(undefined, {
  notation: "compact",
  maximumFractionDigits: 1,
});
function activityDay(value: unknown, full: boolean) {
  const day = new Date(Number(value));
  return Number.isFinite(day.getTime())
    ? (full ? fullDate : dayLabel).format(day)
    : "Unknown day";
}
const ticks = { fill: "var(--color-muted)", fontSize: 13 };
export function ActivityPanel({
  timeline,
}: {
  timeline: Dashboard["timeline"];
}) {
  const shortSeries = timeline.length <= 8;
  return (
    <section className="panel">
      <div className="panel-heading">
        <div>
          <h2>Event activity</h2>
          <p>Daily counts for the latest 90 active days · UTC</p>
        </div>
      </div>
      {timeline.length ? (
        <div className="chart">
          <ResponsiveContainer width="100%" height={208}>
            <BarChart
              data={timeline}
              margin={{ top: 22, right: 12, left: 4, bottom: 0 }}
            >
              <CartesianGrid
                stroke="var(--color-border)"
                strokeDasharray="3 4"
                vertical={false}
              />
              <XAxis
                dataKey="timestamp"
                tickFormatter={(value) => activityDay(value, shortSeries)}
                tick={ticks}
                tickLine={false}
                axisLine={false}
                minTickGap={20}
                tickMargin={10}
              />
              <YAxis
                allowDecimals={false}
                tickFormatter={(value: number) => compactCount.format(value)}
                width={49}
                tick={ticks}
                tickLine={false}
                axisLine={false}
              />
              <Tooltip
                labelFormatter={(value) => activityDay(value, true)}
                cursor={{ fill: "var(--color-elevated)" }}
                contentStyle={{
                  background: "var(--color-surface)",
                  border: "1px solid var(--color-border)",
                  borderRadius: 6,
                }}
              />
              <Bar
                dataKey="count"
                name="Events"
                fill="var(--color-primary)"
                maxBarSize={58}
                radius={[4, 4, 0, 0]}
                isAnimationActive={false}
              >
                {shortSeries && (
                  <LabelList
                    dataKey="count"
                    position="top"
                    fill="var(--color-foreground)"
                    fontSize={14}
                  />
                )}
              </Bar>
            </BarChart>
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
  const segments = counts.filter((item) => item.count > 0);
  return (
    <section className="panel">
      <div className="panel-heading">
        <div>
          <h2>Severity distribution</h2>
          <p>Select a level to inspect its events</p>
        </div>
      </div>
      <div className="severity-breakdown">
        <div className="severity-chart">
          {total > 0 && (
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={segments}
                  dataKey="count"
                  nameKey="severity"
                  innerRadius="76%"
                  outerRadius="97%"
                  paddingAngle={2}
                  stroke="none"
                  isAnimationActive={false}
                >
                  {segments.map((item) => (
                    <Cell key={item.severity} fill={colors[item.severity]} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    background: "var(--color-surface)",
                    border: "1px solid var(--color-border)",
                    borderRadius: 6,
                  }}
                  itemStyle={{ color: "var(--color-foreground)" }}
                />
              </PieChart>
            </ResponsiveContainer>
          )}
          <div className="severity-total" aria-hidden="true">
            <strong>
              {total > 99999 ? compactCount.format(total) : formatNumber(total)}
            </strong>
            {total === 1 ? "event" : "events"}
          </div>
        </div>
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
              <ChevronRight size={16} aria-hidden="true" />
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
