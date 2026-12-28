import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { pageGcTime } from "../../app/query-client";
import { useNavigate } from "react-router-dom";
import {
  ArrowRight,
  Database,
  FileInput,
  Layers,
  Monitor,
  RefreshCw,
  ShieldAlert,
} from "lucide-react";
import { api } from "../../services/ipc";
import {
  defaultDashboardFilter,
  type DashboardFilter,
  type Severity,
} from "../../types/contracts";
import { useSources } from "../../hooks/use-sources";
import { PageHeader } from "../../components/page-header";
import { FilterBar } from "../../components/filter-bar";
import { Button } from "../../components/ui/button";
import { ErrorState, LoadingState } from "../../components/states";
import {
  ActivityPanel,
  RecentEventsPanel,
  SeverityPanel,
  WorkspacePanel,
} from "./dashboard-panels";
import { MetricCard } from "./metric-card";
export default function DashboardPage() {
  const navigate = useNavigate();
  const [filter, setFilter] = useState<DashboardFilter>(defaultDashboardFilter);
  const sources = useSources();
  const dashboard = useQuery({
    queryKey: ["dashboard", filter],
    gcTime: pageGcTime(filter === defaultDashboardFilter),
    queryFn: () => api.dashboard(filter),
  });
  function explore(severity?: Severity, source?: string) {
    const params = new URLSearchParams();
    if (severity) params.set("severity", severity);
    else if (filter.severity[0]) params.set("severity", filter.severity[0]);
    if (source ?? filter.source)
      params.set("source", source ?? filter.source ?? "");
    if (filter.from !== null) params.set("from", String(filter.from));
    if (filter.to !== null) params.set("to", String(filter.to));
    navigate("/events?" + params.toString());
  }
  const data = dashboard.data;
  return (
    <div className="page">
      <PageHeader
        title="Security overview"
        description="A clear view of the events imported into your local workspace."
        actions={
          <>
            <Button
              onClick={() => void dashboard.refetch()}
              disabled={dashboard.isFetching}
            >
              <RefreshCw
                size={15}
                className={dashboard.isFetching ? "spin" : ""}
              />
              Refresh
            </Button>
            <Button variant="primary" onClick={() => navigate("/imports")}>
              <FileInput size={16} />
              Import logs
            </Button>
          </>
        }
      />
      <FilterBar
        value={filter}
        onChange={setFilter}
        sources={sources.data ?? []}
      />
      {dashboard.isPending ? (
        <LoadingState />
      ) : dashboard.isError ? (
        <ErrorState
          error={dashboard.error}
          retry={() => void dashboard.refetch()}
        />
      ) : (
        data && (
          <>
            {data.totalImports === 0 && data.totalEvents === 0 && (
              <div className="onboarding">
                <div className="onboarding-icon">
                  <Database size={28} />
                </div>
                <div>
                  <h2>Start with your first log file</h2>
                  <p>
                    Import JSON, JSONL, CSV, TSV, Syslog, XML, EVTX or text.
                    ThreatTrace keeps raw records and import provenance on this
                    device.
                  </p>
                </div>
                <Button variant="primary" onClick={() => navigate("/imports")}>
                  Import files
                  <ArrowRight size={16} />
                </Button>
              </div>
            )}
            <div className="metrics-grid">
              <MetricCard
                label="Total events"
                value={data.totalEvents}
                note="Within selected scope"
                icon={<Layers size={18} />}
                onClick={() => explore()}
              />
              <MetricCard
                label="Critical events"
                value={
                  data.severityCounts.find(
                    (item) => item.severity === "critical",
                  )?.count ?? 0
                }
                note="Imported severity"
                icon={<ShieldAlert size={18} className="text-danger" />}
                onClick={() => explore("critical")}
              />
              <MetricCard
                label="High severity events"
                value={
                  data.severityCounts.find((item) => item.severity === "high")
                    ?.count ?? 0
                }
                note="Imported severity"
                icon={<ShieldAlert size={18} className="text-warning" />}
                onClick={() => explore("high")}
              />
              <MetricCard
                label="Unique hosts"
                value={data.uniqueHosts}
                note="From source records"
                icon={<Monitor size={18} />}
                onClick={() => explore()}
              />
            </div>
            <div className="dashboard-charts">
              <ActivityPanel
                timeline={data.timeline}
                total={data.totalEvents}
              />
              <SeverityPanel
                counts={data.severityCounts}
                total={data.totalEvents}
                onExplore={(severity) => explore(severity)}
              />
            </div>
            <div className="dashboard-bottom">
              <RecentEventsPanel
                events={data.recentEvents}
                onViewAll={() => explore()}
                onSelect={(id) => navigate("/events?id=" + id)}
              />
              <WorkspacePanel
                database={data.database}
                imports={data.totalImports}
                sources={data.sources}
                onExploreSource={(source) => explore(undefined, source)}
              />
            </div>
            <p className="scope-note">
              Severity comes from source records. Event counts do not imply
              confirmed threats.
            </p>
          </>
        )
      )}
    </div>
  );
}
