import { useEffect, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Activity, ScanSearch } from "lucide-react";
import { PageHeader } from "../../components/page-header";
import { Button } from "../../components/ui/button";
import { ErrorState, LoadingState } from "../../components/states";
import { Failure } from "./controls";
import { api } from "../../services/ipc";
import { defaultEventQuery } from "../../types/contracts";
import { formatNumber } from "../../lib/utils";
import { AlertList } from "./alert-list";
import { RuleList } from "./rule-list";
import "./detection.css";

export default function DetectionPage() {
  const client = useQueryClient();
  const [rules, setRules] = useState(false);
  const [scope, setScope] = useState("");
  const overview = useQuery({
    queryKey: ["detection", "overview"],
    queryFn: api.detectionOverview,
  });
  const status = useQuery({
    queryKey: ["analysis"],
    queryFn: api.analysisStatus,
    staleTime: 0,
    refetchInterval: ({ state }) =>
      state.data && !state.data.finishedAt ? 750 : false,
  });
  const job = status.data;
  const active = !!job && job.finishedAt === null;
  const last = useRef<string | null>(null);
  useEffect(() => {
    if (!job) return;
    if (job.finishedAt === null) {
      last.current = job.id;
    } else if (last.current === job.id) {
      last.current = null;
      void client.invalidateQueries({ queryKey: ["detection"] });
      void client.invalidateQueries({ queryKey: ["indicators"] });
      void client.invalidateQueries({ queryKey: ["attack"] });
    }
  }, [client, job]);
  const start = useMutation({
    mutationFn: () =>
      api.startAnalysis({ ...defaultEventQuery, query: scope.trim() }),
    onSuccess: (job) => client.setQueryData(["analysis"], job),
  });
  const cancel = useMutation({
    mutationFn: api.cancelAnalysis,
    onSuccess: () => status.refetch(),
  });
  return (
    <div className="page">
      <PageHeader
        title="Detections"
        description="Review offline rule matches and the events that triggered them."
      />
      {overview.isPending ? (
        <LoadingState />
      ) : overview.isError ? (
        <ErrorState
          error={overview.error}
          retry={() => void overview.refetch()}
        />
      ) : (
        <div className="panel detection-overview">
          {[
            ["Total alerts", overview.data.totalAlerts],
            ["Critical", overview.data.criticalAlerts],
            ["High", overview.data.highAlerts],
            ["Medium", overview.data.mediumAlerts],
            ["Unique indicators", overview.data.uniqueIocs],
          ].map(([label, value]) => (
            <div key={label}>
              <span className="small-label">{label}</span>
              <strong>{formatNumber(Number(value))}</strong>
            </div>
          ))}
        </div>
      )}
      <section className="panel detection-scan">
        <form
          className="detection-actions"
          onSubmit={(e) => {
            e.preventDefault();
            if (!active && !start.isPending) start.mutate();
          }}
        >
          <Activity size={16} />
          <label htmlFor="analysis-scope">Reanalysis</label>
          <input
            id="analysis-scope"
            disabled={active}
            maxLength={2048}
            value={scope}
            onChange={(e) => setScope(e.target.value)}
            placeholder="Event Explorer query · blank scans all events"
          />
          {active ? (
            <Button
              type="button"
              disabled={cancel.isPending}
              onClick={() => cancel.mutate(job.id)}
            >
              Cancel scan
            </Button>
          ) : (
            <Button
              variant="primary"
              type="submit"
              disabled={start.isPending || status.isPending || status.isError}
            >
              <ScanSearch size={15} />
              {scope.trim() ? "Scan matching events" : "Scan all events"}
            </Button>
          )}
        </form>
        {status.isError && (
          <ErrorState
            error={status.error}
            retry={() => void status.refetch()}
          />
        )}
        {job && (
          <div role="status" className="detection-actions muted small">
            <span>
              Last scan · {job.status} · {formatNumber(job.processed)} /{" "}
              {formatNumber(job.total)} events
            </span>
            {active && (
              <progress
                aria-label="Analysis progress"
                max={job.total || 1}
                value={job.total ? job.processed : undefined}
              />
            )}
            {job.error && <Failure error={job.error} />}
          </div>
        )}
        <Failure error={start.error ?? cancel.error} />
      </section>
      <section className="panel">
        <div className="panel-heading">
          <div className="detection-actions">
            <Button
              variant={!rules ? "primary" : "ghost"}
              aria-pressed={!rules}
              onClick={() => setRules(false)}
            >
              Alerts
            </Button>
            <Button
              variant={rules ? "primary" : "ghost"}
              aria-pressed={rules}
              onClick={() => setRules(true)}
            >
              Detection rules
            </Button>
          </div>
          <span className="muted small">Matches require analyst review.</span>
        </div>
        {rules ? <RuleList /> : <AlertList />}
      </section>
    </div>
  );
}
