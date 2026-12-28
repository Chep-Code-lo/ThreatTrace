import { useState } from "react";
import { pageGcTime } from "../../app/query-client";
import { useSearchParams } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { ColumnDef } from "@tanstack/react-table";
import { Download, Plus, Upload, Star } from "lucide-react";
import { PageHeader } from "../../components/page-header";
import { Button } from "../../components/ui/button";
import { DataTable } from "../../components/data-table";
import { ErrorState, LoadingState } from "../../components/states";
import { api } from "../../services/ipc";
import { formatTime, formatNumber } from "../../lib/utils";
import {
  kinds,
  verdicts,
  type Ioc,
  type IocQuery,
  type IocPreview,
  type Kind,
  type Verdict,
} from "../../types/indicators";
import { Failure, Pager } from "../detection/controls";
import "../detection/detection.css";
import { IndicatorDrawer } from "./indicator-drawer";

const columns: ColumnDef<Ioc>[] = [
  {
    header: "Watch",
    size: 80,
    cell: ({ row }) =>
      row.original.watchlist ? (
        <Star
          aria-label="On watchlist"
          size={15}
          color="#eabd63"
          fill="currentColor"
        />
      ) : (
        "—"
      ),
  },
  { header: "Type", size: 100, accessorKey: "kind" },
  { header: "Indicator", size: 300, accessorKey: "value" },
  {
    header: "Local verdict",
    size: 140,
    cell: ({ row }) => row.original.verdict.replace("_", " "),
  },
  {
    header: "Confidence",
    size: 110,
    cell: ({ row }) => row.original.confidence + "%",
  },
  {
    header: "Last seen",
    size: 180,
    cell: ({ row }) => formatTime(row.original.lastSeen),
  },
];
const initial: IocQuery = {
  kind: null,
  query: "",
  verdict: null,
  watchlist: null,
  limit: 25,
  cursor: null,
};

export default function IndicatorsPage() {
  const client = useQueryClient();
  const [params, setParams] = useSearchParams();
  const id = Number(params.get("id"));
  const selected = id > 0 && Number.isSafeInteger(id) ? id : null;
  const [creating, setCreating] = useState(false);
  const [term, setTerm] = useState("");
  const [filter, setFilter] = useState(initial);
  const [pages, setPages] = useState<number[]>([]);
  const [staged, setStaged] = useState<IocPreview | null>(null);
  const [notice, setNotice] = useState("");
  const request = { ...filter, cursor: pages.at(-1) ?? null };
  const update = (values: Partial<IocQuery>) => {
    setPages([]);
    setFilter({ ...filter, ...values });
  };
  const summary = useQuery({
    queryKey: ["indicators", "overview"],
    queryFn: api.iocOverview,
  });
  const list = useQuery({
    queryKey: ["indicators", "list", request],
    gcTime: pageGcTime(filter === initial && request.cursor === null),
    queryFn: () => api.iocs(request),
  });
  const next = list.data?.nextCursor;
  function refresh(message: string) {
    setNotice(message);
    setPages([]);
    void client.invalidateQueries({ queryKey: ["indicators"] });
    void client.invalidateQueries({ queryKey: ["detection"] });
  }
  const bulk = useMutation({
    mutationFn: ({ ids, enabled }: { ids: number[]; enabled: boolean }) =>
      api.setWatchlist(ids, enabled),
    onSuccess: (n) => refresh("Updated watchlist for " + n + " indicators."),
  });
  const pick = useMutation({
    mutationFn: api.selectIocFile,
    onSuccess: (file) => {
      setStaged(file);
      setNotice("");
    },
  });
  const apply = useMutation({
    mutationFn: ({ id, confirmed }: { id: string; confirmed: boolean }) =>
      api.importIocFile(id, confirmed),
    onSuccess: (n) => {
      if (n) refresh("Imported " + n + " source rows.");
    },
    onSettled: () => setStaged(null),
  });
  const save = useMutation({
    mutationFn: () => api.exportIocFile(filter),
    onSuccess: (n) =>
      setNotice(
        n === null ? "Export cancelled." : "Exported " + n + " source rows.",
      ),
  });
  function close() {
    setCreating(false);
    setParams({}, { replace: true });
  }
  const busy =
    pick.isPending || apply.isPending || save.isPending || bulk.isPending;
  const ids = list.data?.items.map((i) => i.id) ?? [];
  return (
    <div className="page">
      <PageHeader
        title="IOC Intelligence"
        description="Review observed indicators and record local assessments. No external lookups."
        actions={
          <>
            <Button
              disabled={busy || !!staged}
              onClick={() => {
                apply.reset();
                pick.mutate();
              }}
            >
              <Upload size={15} />
              Import JSON
            </Button>
            <Button
              disabled={busy || !list.data?.total}
              onClick={() => save.mutate()}
            >
              <Download size={15} />
              Export filtered
            </Button>
            <Button variant="primary" onClick={() => setCreating(true)}>
              <Plus size={15} />
              Add indicator
            </Button>
          </>
        }
      />
      {summary.isPending ? (
        <LoadingState />
      ) : summary.isError ? (
        <ErrorState
          error={summary.error}
          retry={() => void summary.refetch()}
        />
      ) : (
        <div className="panel detection-overview">
          {[
            ["Indicators", summary.data.total],
            ["Watchlist", summary.data.watchlist],
            ["Needs review", summary.data.needsReview],
            ["Suspicious", summary.data.suspicious],
            ["Malicious", summary.data.malicious],
          ].map(([label, count]) => (
            <div key={label}>
              <span className="small-label">{label}</span>
              <strong>{formatNumber(Number(count))}</strong>
            </div>
          ))}
        </div>
      )}
      {staged && (
        <section className="panel detection-scan detection-form">
          <strong>
            {staged.file.name} · {formatNumber(staged.rows)} validated source
            rows
          </strong>
          <span>
            Matching indicators will receive the imported verdict, confidence,
            tags, assessment and watchlist state. Existing observations and
            sources are retained. Later rows take precedence.
          </span>
          <div className="detection-actions">
            {[true, false].map((confirmed) => (
              <Button
                key={String(confirmed)}
                disabled={apply.isPending}
                variant={confirmed ? "primary" : "secondary"}
                onClick={() => apply.mutate({ id: staged.file.id, confirmed })}
              >
                {confirmed ? "Confirm import" : "Discard"}
              </Button>
            ))}
          </div>
        </section>
      )}
      {notice && <div role="status">{notice}</div>}
      {busy && <LoadingState label="Processing local indicators…" />}
      <Failure error={pick.error ?? apply.error ?? save.error ?? bulk.error} />
      <section className="panel">
        <form
          className="filter-bar"
          onSubmit={(e) => {
            e.preventDefault();
            update({ query: term.trim() });
          }}
        >
          <input
            aria-label="Indicator search"
            value={term}
            onChange={(e) => setTerm(e.target.value)}
            placeholder="Search indicator values"
            maxLength={512}
          />
          <select
            aria-label="Indicator type"
            value={filter.kind ?? ""}
            onChange={(e) => update({ kind: (e.target.value as Kind) || null })}
          >
            <option value="">All types</option>
            {kinds.map((k) => (
              <option key={k}>{k}</option>
            ))}
          </select>
          <select
            aria-label="Verdict filter"
            value={filter.verdict ?? ""}
            onChange={(e) =>
              update({ verdict: (e.target.value as Verdict) || null })
            }
          >
            <option value="">All verdicts</option>
            {verdicts.map((v) => (
              <option key={v} value={v}>
                {v.replace("_", " ")}
              </option>
            ))}
          </select>
          <select
            aria-label="Watchlist filter"
            value={filter.watchlist === null ? "" : String(filter.watchlist)}
            onChange={(e) =>
              update({
                watchlist:
                  e.target.value === "" ? null : e.target.value === "true",
              })
            }
          >
            <option value="">All indicators</option>
            <option value="true">On watchlist</option>
            <option value="false">Off watchlist</option>
          </select>
          <Button type="submit">Search</Button>
        </form>
        {list.isPending ? (
          <LoadingState />
        ) : list.isError ? (
          <ErrorState error={list.error} retry={() => void list.refetch()} />
        ) : (
          <>
            <DataTable
              label="Local indicators"
              columns={columns}
              data={list.data.items}
              onSelect={(i) =>
                setParams({ id: String(i.id) }, { replace: true })
              }
            />
            <div className="panel-heading">
              <span>{formatNumber(list.data.total)} matching indicators</span>
              <div className="detection-actions">
                {ids.length > 0 &&
                  [true, false].map((enabled) => (
                    <Button
                      key={String(enabled)}
                      size="sm"
                      disabled={busy}
                      onClick={() => bulk.mutate({ ids, enabled })}
                    >
                      {enabled ? "Watch page" : "Unwatch page"} ({ids.length})
                    </Button>
                  ))}
              </div>
              <Pager
                next={next ? () => setPages([...pages, next]) : undefined}
                back={
                  pages.length ? () => setPages(pages.slice(0, -1)) : undefined
                }
              />
            </div>
          </>
        )}
      </section>
      {(selected || creating) && (
        <IndicatorDrawer
          key={selected ?? "new"}
          id={selected}
          close={close}
          saved={() => {
            close();
            refresh("Local indicator saved.");
          }}
        />
      )}
    </div>
  );
}
