import { useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { ColumnDef } from "@tanstack/react-table";
import { DataTable } from "../../components/data-table";
import { PageHeader } from "../../components/page-header";
import { SeverityBadge } from "../../components/severity-badge";
import { Button } from "../../components/ui/button";
import { ErrorState, LoadingState } from "../../components/states";
import { api } from "../../services/ipc";
import { formatNumber, formatTime } from "../../lib/utils";
import { defaultEventQuery, type EventSummary } from "../../types/contracts";
import {
  correlationFields,
  type CorrelationField,
  type CorrelationGroup,
} from "../../types/correlation";
import { Failure, Pager } from "../detection/controls";
import "../detection/detection.css";
import "./correlation.css";

const columns: ColumnDef<EventSummary>[] = [
  {
    header: "Event time",
    size: 190,
    cell: ({ row }) => formatTime(row.original.timestamp),
  },
  { header: "Event", size: 76, cell: ({ row }) => "#" + row.original.id },
  {
    header: "Severity",
    size: 110,
    cell: ({ row }) => <SeverityBadge severity={row.original.severity} />,
  },
  { header: "Host", size: 155, cell: ({ row }) => row.original.host ?? "—" },
  { header: "Source", accessorKey: "source", size: 160 },
  {
    header: "Message",
    size: 300,
    cell: ({ row }) => row.original.message || "—",
  },
];
const labels: Record<string, string> = {
  host: "Host",
  user: "User",
  process_id: "Process ID",
  parent_process_id: "Parent process ID",
  source_ip: "Source IP",
  destination_ip: "Destination IP",
  ioc: "Indicator",
  rule_match: "Rule match",
  event_type: "Event type",
  sequence: "Ordered sequence",
  possible_parent: "Possible parent → child",
};

export default function CorrelationPage() {
  const client = useQueryClient();
  const [query, setQuery] = useState("");
  const [seconds, setSeconds] = useState("300");
  const [max, setMax] = useState("500");
  const [steps, setSteps] = useState("");
  const [fields, setFields] = useState<CorrelationField[]>([
    "host",
    "user",
    "process_id",
    "parent_process_id",
    "ioc",
  ]);
  const status = useQuery({
    queryKey: ["correlation", "status"],
    queryFn: api.correlationStatus,
    staleTime: 0,
    refetchInterval: ({ state }) =>
      state.data && !state.data.finishedAt ? 600 : false,
  });
  const job = status.data;
  const active = !!job && job.finishedAt === null;
  const start = useMutation({
    mutationFn: () =>
      api.startCorrelation({
        scope: { ...defaultEventQuery, query: query.trim() },
        fields,
        windowMs: Number(seconds) * 1000,
        maxEvents: Number(max),
        sequence: steps
          .split("\n")
          .map((v) => v.trim())
          .filter(Boolean),
      }),
    onSuccess: (job) => client.setQueryData(["correlation", "status"], job),
  });
  const cancel = useMutation({
    mutationFn: api.cancelCorrelation,
    onSuccess: () => status.refetch(),
  });
  return (
    <div className="page">
      <PageHeader
        title="Event correlation"
        description="Explore shared values and event order within a local time window. Relationships are hypotheses."
      />
      <form
        className="panel detection-scan correlation-form"
        onSubmit={(e) => {
          e.preventDefault();
          if (!active && !start.isPending) start.mutate();
        }}
      >
        <div className="correlation-scope">
          <label>
            Event Explorer query
            <input
              placeholder="Blank includes all events"
              value={query}
              maxLength={4096}
              onChange={(e) => setQuery(e.target.value)}
            />
          </label>
          <label>
            Window (seconds)
            <input
              type="number"
              min="1"
              max="86400"
              value={seconds}
              required
              onChange={(e) => setSeconds(e.target.value)}
            />
          </label>
          <label>
            Latest event IDs
            <input
              type="number"
              min="1"
              max="2000"
              value={max}
              required
              onChange={(e) => setMax(e.target.value)}
            />
          </label>
        </div>
        <div className="detection-actions">
          {correlationFields.map((field) => (
            <label className="correlation-check" key={field}>
              <input
                type="checkbox"
                checked={fields.includes(field)}
                onChange={(e) =>
                  setFields(
                    e.target.checked
                      ? [...fields, field]
                      : fields.filter((f) => f !== field),
                  )
                }
              />
              {labels[field]}
            </label>
          ))}
        </div>
        <details className="detection-form">
          <summary>
            Ordered sequence {steps.trim() ? "· configured" : "· optional"}
          </summary>
          <label>
            One Explorer query per step, up to 16 steps
            <textarea
              maxLength={8208}
              value={steps}
              onChange={(e) => setSteps(e.target.value)}
            />
          </label>
        </details>
        <div className="detection-actions">
          {active ? (
            <Button
              type="button"
              disabled={cancel.isPending}
              onClick={() => cancel.mutate(job.id)}
            >
              Cancel correlation
            </Button>
          ) : (
            <Button
              type="submit"
              variant="primary"
              disabled={
                status.isPending ||
                status.isError ||
                start.isPending ||
                (!fields.length && !steps.trim())
              }
            >
              Run correlation
            </Button>
          )}
          {job && (
            <span role="status" className="muted">
              Last run · {job.status} · {job.processed} / {job.total} events
            </span>
          )}
          {active && (
            <progress
              aria-label="Correlation progress"
              max={job.total || 1}
              value={job.total ? job.processed : undefined}
            />
          )}
        </div>
        {status.isError && (
          <ErrorState
            error={status.error}
            retry={() => void status.refetch()}
          />
        )}
        <Failure error={start.error ?? cancel.error ?? job?.error} />
      </form>
      {status.isPending ? (
        <LoadingState />
      ) : job?.status === "completed" ? (
        <Results key={job.id} jobId={job.id} />
      ) : !job && !status.isError ? (
        <p className="muted">
          Run a scope to view its timeline and related events.
        </p>
      ) : null}
    </div>
  );
}
function Results({ jobId }: { jobId: string }) {
  const [groupOffset, setGroupOffset] = useState(0);
  const [timelineOffset, setTimelineOffset] = useState(0);
  const [group, setGroup] = useState<string | null>(null);
  const navigate = useNavigate();
  const request = { jobId, groupOffset, timelineOffset, group };
  const data = useQuery({
    queryKey: ["correlation", "page", request],
    queryFn: () => api.correlationPage(request),
    gcTime: 0,
  });
  function focus(id: string | null) {
    setGroup(id);
    setTimelineOffset(0);
  }
  function page(offset: number) {
    setGroupOffset(offset);
    focus(null);
  }
  if (data.isPending) return <LoadingState />;
  if (data.isError)
    return <ErrorState error={data.error} retry={() => void data.refetch()} />;
  const {
    request: scope,
    result,
    groupCount,
    timeline,
    timelineCount,
  } = data.data;
  return (
    <>
      <section className="panel">
        <div className="panel-heading">
          <strong>{formatNumber(groupCount)} relationship hypotheses</strong>
          <span className="muted small">
            {formatNumber(result.eventsExamined)} of{" "}
            {formatNumber(result.totalMatchingEvents)} examined ·{" "}
            {scope.windowMs / 1000}s window
          </span>
          <Pager
            back={groupOffset ? () => page(groupOffset - 10) : undefined}
            next={
              groupOffset + 10 < groupCount
                ? () => page(groupOffset + 10)
                : undefined
            }
          />
        </div>
        <div className="correlation-results">
          <div className="small muted">
            Saved scope · {scope.scope.query || "All events"} ·{" "}
            {scope.fields.map((f) => labels[f]).join(", ")}
          </div>
          {scope.sequence.length > 0 && (
            <div className="small">Sequence · {scope.sequence.join(" → ")}</div>
          )}
          {result.truncated && (
            <strong className="correlation-limit">
              Partial results. Narrow the query or adjust the event limit.
            </strong>
          )}
          {!result.groups.length && (
            <p>No relationships matched in this window.</p>
          )}
          {result.groups.map((g) => (
            <Group
              key={g.id}
              item={g}
              active={group === g.id}
              select={() => focus(group === g.id ? null : g.id)}
            />
          ))}
          <details>
            <summary>Interpretation and limits</summary>
            {result.limitations.map((note) => (
              <p key={note}>{note}</p>
            ))}
          </details>
        </div>
      </section>
      <section className="panel">
        <div className="panel-heading">
          <strong>
            {group ? "Related events" : "Observed timeline"} ·{" "}
            {formatNumber(timelineCount)}
          </strong>
          {group && (
            <Button size="sm" onClick={() => focus(null)}>
              Show full timeline
            </Button>
          )}
          <Pager
            back={
              timelineOffset
                ? () => setTimelineOffset(timelineOffset - 25)
                : undefined
            }
            next={
              timelineOffset + 25 < timelineCount
                ? () => setTimelineOffset(timelineOffset + 25)
                : undefined
            }
          />
        </div>
        <DataTable
          label="Chronological events"
          data={timeline}
          columns={columns}
          onSelect={(e) => navigate("/events?id=" + e.id)}
        />
      </section>
    </>
  );
}
function Group({
  item,
  active,
  select,
}: {
  item: CorrelationGroup;
  active: boolean;
  select: () => void;
}) {
  const ordered =
    item.relationship === "sequence" || item.relationship === "possible_parent";
  return (
    <div className="correlation-group">
      <div>
        <strong>{labels[item.relationship] ?? item.relationship} · </strong>
        {item.relationship === "ioc" ? (
          <Link className="detection-link" to={"/indicators?id=" + item.value}>
            Indicator #{item.value}
          </Link>
        ) : (
          item.value
        )}
        <div className="small muted">
          {formatTime(item.firstSeen)} – {formatTime(item.lastSeen)}
        </div>
        {ordered && (
          <div className="detection-actions">
            {item.eventIds.map((id, i) => (
              <Link key={id} className="detection-link" to={"/events?id=" + id}>
                {i ? "→ " : ""}#{id}
              </Link>
            ))}
          </div>
        )}
      </div>
      <Button
        size="sm"
        variant={active ? "primary" : "secondary"}
        aria-pressed={active}
        onClick={select}
      >
        {active ? "Clear focus" : "View " + item.eventIds.length + " events"}
      </Button>
    </div>
  );
}
