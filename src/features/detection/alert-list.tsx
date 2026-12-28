import { useState } from "react";
import { pageGcTime } from "../../app/query-client";
import { Link, useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { ColumnDef } from "@tanstack/react-table";
import { DataTable } from "../../components/data-table";
import { SeverityBadge } from "../../components/severity-badge";
import { Button } from "../../components/ui/button";
import { Dialog } from "../../components/ui/dialog";
import { ErrorState, LoadingState } from "../../components/states";
import { api } from "../../services/ipc";
import { formatNumber, formatTime } from "../../lib/utils";
import { severities, type Severity } from "../../types/contracts";
import {
  statuses,
  type Alert,
  type AlertDetail,
  type ReviewStatus,
} from "../../types/detection";
import { Failure, Pager } from "./controls";

const columns: ColumnDef<Alert>[] = [
  {
    header: "Severity",
    size: 112,
    cell: ({ row }) => <SeverityBadge severity={row.original.severity} />,
  },
  { header: "Alert", accessorKey: "title", size: 270 },
  {
    header: "Review",
    size: 130,
    cell: ({ row }) => row.original.status.replace("_", " "),
  },
  { header: "Event", size: 85, cell: ({ row }) => "#" + row.original.eventId },
  { header: "Rule version", size: 105, accessorKey: "ruleVersion" },
  {
    header: "Detected",
    size: 180,
    cell: ({ row }) => formatTime(row.original.createdAt),
  },
];
export function AlertList() {
  const [term, setTerm] = useState("");
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState<Severity | null>(null);
  const [status, setStatus] = useState<ReviewStatus | null>(null);
  const [pages, setPages] = useState<number[]>([]);
  const [params, setParams] = useSearchParams();
  const id = Number(params.get("id"));
  const selected = Number.isSafeInteger(id) && id > 0 ? id : null;
  const setSelected = (value: number | null) =>
    setParams(value ? { id: String(value) } : {}, { replace: true });
  const request = {
    query,
    severity,
    status,
    cursor: pages.at(-1) ?? null,
    limit: 25,
  };
  const alerts = useQuery({
    queryKey: ["detection", "alerts", request],
    gcTime: pageGcTime(
      !query && !severity && !status && request.cursor === null,
    ),
    queryFn: () => api.alerts(request),
  });
  const next = alerts.data?.nextCursor;
  return (
    <>
      <form
        className="filter-bar"
        onSubmit={(e) => {
          e.preventDefault();
          setQuery(term.trim());
          setPages([]);
        }}
      >
        <input
          aria-label="Alert search"
          placeholder="Search alert titles or descriptions"
          maxLength={512}
          value={term}
          onChange={(e) => setTerm(e.target.value)}
        />
        <select
          aria-label="Alert severity"
          value={severity ?? ""}
          onChange={(e) => {
            setSeverity((e.target.value as Severity) || null);
            setPages([]);
          }}
        >
          <option value="">All severities</option>
          {severities.map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
        <select
          aria-label="Review filter"
          value={status ?? ""}
          onChange={(e) => {
            setStatus((e.target.value as ReviewStatus) || null);
            setPages([]);
          }}
        >
          <option value="">All statuses</option>
          {statuses.map((s) => (
            <option key={s} value={s}>
              {s.replace("_", " ")}
            </option>
          ))}
        </select>
        <Button type="submit">Search alerts</Button>
      </form>
      {alerts.isPending ? (
        <LoadingState />
      ) : alerts.isError ? (
        <ErrorState error={alerts.error} retry={() => void alerts.refetch()} />
      ) : (
        <>
          <DataTable
            label="Detection alerts"
            data={alerts.data.items}
            columns={columns}
            onSelect={(a) => setSelected(a.id)}
          />
          <div className="panel-heading">
            <span>{formatNumber(alerts.data.total)} matching alerts</span>
            <Pager
              back={
                pages.length ? () => setPages(pages.slice(0, -1)) : undefined
              }
              next={next ? () => setPages([...pages, next]) : undefined}
            />
          </div>
        </>
      )}
      {selected && (
        <AlertDrawer id={selected} close={() => setSelected(null)} />
      )}
    </>
  );
}
function AlertDrawer({ id, close }: { id: number; close: () => void }) {
  const detail = useQuery({
    queryKey: ["detection", "alert", id],
    queryFn: () => api.alert(id),
    gcTime: 0,
  });
  return (
    <Dialog
      open
      side
      onOpenChange={(open) => {
        if (!open) close();
      }}
      title={detail.data?.alert.title ?? "Alert review"}
      description={"Alert #" + id + " · Offline detection hypothesis"}
    >
      {detail.isPending ? (
        <LoadingState />
      ) : detail.isError ? (
        <ErrorState error={detail.error} retry={() => void detail.refetch()} />
      ) : (
        <Review detail={detail.data} close={close} />
      )}
    </Dialog>
  );
}
function Review({ detail, close }: { detail: AlertDetail; close: () => void }) {
  const { alert, rule, event, iocs } = detail;
  const [notes, setNotes] = useState(alert.notes);
  const [status, setStatus] = useState(alert.status);
  const client = useQueryClient();
  const save = useMutation({
    mutationFn: () => api.reviewAlert({ id: alert.id, notes, status }),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ["detection", "alerts"] });
      close();
    },
  });
  return (
    <div className="detection-form">
      <div className="detection-actions">
        <SeverityBadge severity={alert.severity} />
        <span>
          Confidence {alert.confidence}% · Rule v{alert.ruleVersion}
        </span>
      </div>
      <p>{alert.description}</p>
      <Link
        className="detection-link"
        to={"/investigations?kind=alert&item=" + alert.id}
      >
        Link alert to a case ↗
      </Link>
      <Link className="detection-link" to={"/events?id=" + event.id}>
        Open event #{event.id} in Explorer ↗
      </Link>
      <p className="muted">
        {event.source} · {event.host ?? "Host unknown"} ·{" "}
        {formatTime(event.timestamp)}
      </p>
      <pre className="raw-view">{event.message || "No message supplied."}</pre>
      <details>
        <summary>Matched rule · {rule.id}</summary>
        <pre className="raw-view">{JSON.stringify(rule, null, 2)}</pre>
      </details>
      <details>
        <summary>Supporting events ({alert.evidenceEventIds.length})</summary>
        <div className="detection-evidence">
          {alert.evidenceEventIds.map((id) => (
            <Link key={id} className="detection-link" to={"/events?id=" + id}>
              #{id}
            </Link>
          ))}
        </div>
      </details>
      {iocs.length > 0 && (
        <details>
          <summary>
            Linked indicators ({iocs.length}
            {iocs.length === 100 ? "+" : ""})
          </summary>
          {iocs.map((i) => (
            <p key={i.id}>
              <Link className="detection-link" to={"/indicators?id=" + i.id}>
                {i.kind} · {i.value} · {i.verdict}
              </Link>
            </p>
          ))}
        </details>
      )}
      <label>
        Review status
        <select
          value={status}
          onChange={(e) => setStatus(e.target.value as ReviewStatus)}
        >
          {statuses.map((s) => (
            <option key={s} value={s}>
              {s.replace("_", " ")}
            </option>
          ))}
        </select>
      </label>
      <label>
        Analyst notes
        <textarea
          rows={4}
          maxLength={8192}
          value={notes}
          placeholder={
            status === "false_positive"
              ? "A reason is required"
              : "Optional review notes"
          }
          onChange={(e) => setNotes(e.target.value)}
        />
      </label>
      <Failure error={save.error} />
      <Button
        disabled={
          save.isPending || (status === "false_positive" && !notes.trim())
        }
        variant="primary"
        onClick={() => save.mutate()}
      >
        Save review
      </Button>
    </div>
  );
}
