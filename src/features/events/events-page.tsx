import { useEffect, useMemo, useRef, useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { pageGcTime } from "../../app/query-client";
import { useSearchParams } from "react-router-dom";
import {
  ArrowDown,
  ArrowUp,
  ChevronLeft,
  ChevronRight,
  Download,
  RefreshCw,
  Search,
} from "lucide-react";
import type { ColumnDef } from "@tanstack/react-table";
import { api } from "../../services/ipc";
import {
  defaultEventQuery,
  severities,
  type DashboardFilter,
  type EventSummary,
  type Severity,
} from "../../types/contracts";
import { formatNumber, formatTime } from "../../lib/utils";
import { useSources } from "../../hooks/use-sources";
import { PageHeader } from "../../components/page-header";
import { FilterBar } from "../../components/filter-bar";
import { DataTable } from "../../components/data-table";
import { SeverityBadge } from "../../components/severity-badge";
import { Button } from "../../components/ui/button";
import { ErrorState, LoadingState } from "../../components/states";
import { EventDetailPanel } from "./event-detail";
function parseTime(value: string | null): number | null {
  if (!value) return null;
  const number = Number(value);
  return Number.isFinite(number) ? number : null;
}
export default function EventsPage() {
  const [params, setParams] = useSearchParams();
  const search = params.get("q") ?? "";
  const searchBox = useRef<HTMLInputElement>(null);
  // Keep drafts in the form until submission. Sync URL navigation without
  // remounting the input or rendering the table for each keystroke.
  useEffect(() => {
    if (searchBox.current && searchBox.current.value !== search) {
      searchBox.current.value = search;
    }
  }, [search]);
  const scopeKey = JSON.stringify([
    search,
    params.get("severity"),
    params.get("source"),
    params.get("from"),
    params.get("to"),
  ]);
  const [cursorState, setCursorState] = useState<{
    scope: string;
    cursors: number[];
  }>({ scope: scopeKey, cursors: [] });
  const cursors = cursorState.scope === scopeKey ? cursorState.cursors : [];
  function setCursors(value: number[] | ((previous: number[]) => number[])) {
    setCursorState((previous) => ({
      scope: scopeKey,
      cursors:
        typeof value === "function"
          ? value(previous.scope === scopeKey ? previous.cursors : [])
          : value,
    }));
  }
  const [direction, setDirection] = useState<"asc" | "desc">("desc");
  const [exportMessage, setExportMessage] = useState<string | null>(null);
  const sources = useSources();
  const selectedSeverity = params.get("severity");
  const filter: DashboardFilter = {
    from: parseTime(params.get("from")),
    to: parseTime(params.get("to")),
    source: params.get("source"),
    severity:
      selectedSeverity && severities.includes(selectedSeverity as Severity)
        ? [selectedSeverity as Severity]
        : [],
  };
  const request = {
    ...defaultEventQuery,
    ...filter,
    query: search,
    cursor: cursors.at(-1) ?? null,
    direction,
  };
  const events = useQuery({
    queryKey: ["events", request],
    gcTime: pageGcTime(
      params.size === 0 && request.cursor === null && direction === "desc",
    ),
    queryFn: () => api.events(request),
  });
  const exported = useMutation({
    mutationFn: () => api.exportEvents({ ...request, cursor: null }),
    onSuccess: (result) =>
      setExportMessage(
        result.cancelled
          ? "Export cancelled."
          : `Exported ${formatNumber(result.exported)} matching ${result.exported === 1 ? "event" : "events"}.`,
      ),
  });
  const cancelExport = useMutation({ mutationFn: api.cancelExport });
  const columns = useMemo<ColumnDef<EventSummary>[]>(
    () => [
      {
        accessorKey: "id",
        header: "ID",
        size: 94,
        cell: (info) => (
          <span className="mono muted">#{String(info.getValue())}</span>
        ),
      },
      {
        accessorKey: "timestamp",
        header: "Event time",
        size: 170,
        cell: (info) => (
          <span className="mono small">
            {formatTime(info.row.original.timestamp)}
          </span>
        ),
      },
      {
        accessorKey: "severity",
        header: "Severity",
        size: 110,
        cell: (info) => <SeverityBadge severity={info.row.original.severity} />,
      },
      {
        accessorKey: "host",
        header: "Host",
        size: 176,
        cell: (info) => (
          <span
            className="truncate"
            title={info.row.original.host ?? undefined}
          >
            {info.row.original.host ?? "—"}
          </span>
        ),
      },
      {
        accessorKey: "source",
        header: "Source",
        size: 150,
        cell: (info) => (
          <span className="truncate" title={info.row.original.source}>
            {info.row.original.source}
          </span>
        ),
      },
      {
        accessorKey: "message",
        header: "Message",
        size: 339,
        cell: (info) => (
          <span className="truncate" title={info.row.original.message}>
            {info.row.original.message ||
              info.row.original.eventType ||
              "Event record"}
          </span>
        ),
      },
    ],
    [],
  );
  function updateFilter(value: DashboardFilter) {
    const next = new URLSearchParams(params);
    ["severity", "source", "from", "to"].forEach((key) => next.delete(key));
    if (value.severity[0]) next.set("severity", value.severity[0]);
    if (value.source) next.set("source", value.source);
    if (value.from !== null) next.set("from", String(value.from));
    if (value.to !== null) next.set("to", String(value.to));
    setCursors([]);
    setParams(next);
  }
  function selectEvent(id: number | null) {
    const next = new URLSearchParams(params);
    if (id === null) next.delete("id");
    else next.set("id", String(id));
    setParams(next, { replace: true });
  }
  const detailId = parseTime(params.get("id"));
  return (
    <div className="page">
      <PageHeader
        title="Event Explorer"
        description="Search normalized records and inspect their original source data."
        actions={
          <>
            <Button
              onClick={() => void events.refetch()}
              disabled={events.isFetching}
            >
              <RefreshCw size={15} />
              Refresh
            </Button>
            <Button
              onClick={() => {
                setExportMessage(null);
                exported.mutate();
              }}
              disabled={exported.isPending || !events.data?.total}
            >
              <Download size={15} />
              {exported.isPending ? "Exporting…" : "Export CSV"}
            </Button>
            {exported.isPending && (
              <Button
                variant="danger"
                onClick={() => cancelExport.mutate()}
                disabled={cancelExport.isPending}
              >
                Cancel export
              </Button>
            )}
          </>
        }
      />
      <form
        className="search-form"
        onSubmit={(e) => {
          e.preventDefault();
          const input = searchBox.current?.value.trim();
          const next = new URLSearchParams(params);
          if (input) next.set("q", input);
          else next.delete("q");
          setCursors([]);
          setParams(next);
        }}
      >
        <Search size={18} />
        <input
          ref={searchBox}
          aria-label="Search query"
          defaultValue={search}
          maxLength={2048}
          placeholder='Search events, or use host="workstation-01" AND severity=high'
        />
        <Button type="submit" variant="primary">
          Search
        </Button>
      </form>
      <details className="query-help">
        <summary>Query syntax</summary>
        <p>
          Use free text, <code>AND</code>, <code>OR</code>, <code>NOT</code>,
          and parentheses. Use typed fields such as{" "}
          <code>host="server-01"</code>, <code>severity=high</code>,{" "}
          <code>id&gt;100</code>, <code>host:*</code>, a wildcard like{" "}
          <code>host:web*</code>, or CIDR matching like{" "}
          <code>source_ip:10.0.0.0/8</code>. Unknown fields and malformed
          expressions return a validation error.
        </p>
      </details>
      <FilterBar
        value={filter}
        onChange={updateFilter}
        sources={sources.data ?? []}
      />
      {exported.isError && (
        <div className="inline-error" role="alert">
          {exported.error.message}
        </div>
      )}
      {cancelExport.isError && (
        <div className="inline-error" role="alert">
          {cancelExport.error.message}
        </div>
      )}
      {exportMessage && (
        <p className="inline-message" role="status">
          {exportMessage}
        </p>
      )}
      <section className="panel events-panel">
        <div className="panel-heading">
          <div>
            <h2>
              Event records{" "}
              <span className="count-badge">
                {events.data ? formatNumber(events.data.total) : "…"}
              </span>
            </h2>
            <p>Select a row to inspect the original record and its source.</p>
          </div>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => {
              setDirection((value) => (value === "desc" ? "asc" : "desc"));
              setCursors([]);
            }}
          >
            {direction === "desc" ? (
              <ArrowDown size={14} />
            ) : (
              <ArrowUp size={14} />
            )}
            {direction === "desc"
              ? "Newest ingested first"
              : "Oldest ingested first"}
          </Button>
        </div>
        {events.isPending ? (
          <LoadingState />
        ) : events.isError ? (
          <ErrorState
            error={events.error}
            retry={() => void events.refetch()}
          />
        ) : (
          events.data && (
            <DataTable
              data={events.data.items}
              columns={columns}
              label="Security events"
              onSelect={(event) => selectEvent(event.id)}
            />
          )
        )}
        <div className="table-footer">
          <span>
            {events.data
              ? `${events.data.items.length} ${events.data.items.length === 1 ? "record" : "records"} on page ${cursors.length + 1}`
              : "Querying local records"}
          </span>
          <div>
            <Button
              size="sm"
              disabled={!cursors.length || events.isFetching}
              onClick={() => setCursors((previous) => previous.slice(0, -1))}
            >
              <ChevronLeft size={14} />
              Previous
            </Button>
            <Button
              size="sm"
              disabled={events.data?.nextCursor == null || events.isFetching}
              onClick={() => {
                const cursor = events.data?.nextCursor;
                if (cursor != null)
                  setCursors((previous) => [...previous, cursor]);
              }}
            >
              Next
              <ChevronRight size={14} />
            </Button>
          </div>
        </div>
      </section>
      <EventDetailPanel
        key={detailId}
        id={detailId}
        onClose={() => selectEvent(null)}
      />
    </div>
  );
}
