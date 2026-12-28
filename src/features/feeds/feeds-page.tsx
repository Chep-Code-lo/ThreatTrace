import { useEffect, useRef, useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { ColumnDef } from "@tanstack/react-table";
import { Upload } from "lucide-react";
import { PageHeader } from "../../components/page-header";
import { Button } from "../../components/ui/button";
import { Dialog } from "../../components/ui/dialog";
import { DataTable } from "../../components/data-table";
import { ErrorState, LoadingState, EmptyState } from "../../components/states";
import { api } from "../../services/ipc";
import { formatTime, formatBytes, formatNumber } from "../../lib/utils";
import { Failure } from "../detection/controls";
import type { Feed, FeedKind, FeedJob } from "../../types/feeds";
import type { FileSelection } from "../../types/contracts";
import "../detection/detection.css";

const formats: Record<FeedKind, string> = {
  local_csv: "CSV",
  local_json: "JSON",
  stix: "STIX JSON",
};
const columns: ColumnDef<Feed>[] = [
  { header: "Source", accessorKey: "name", size: 240 },
  {
    header: "Format",
    size: 110,
    cell: ({ row }) => formats[row.original.kind],
  },
  {
    header: "Status",
    size: 200,
    cell: ({ row }) => row.original.status.replaceAll("_", " "),
  },
  { header: "New indicators", accessorKey: "records", size: 132 },
  {
    header: "Finished",
    size: 180,
    cell: ({ row }) =>
      row.original.lastSyncedAt === null
        ? "—"
        : formatTime(row.original.lastSyncedAt),
  },
];
export default function FeedsPage() {
  const client = useQueryClient();
  const [file, setFile] = useState<FileSelection | null>(null);
  const [selected, setSelected] = useState<string | null>(null);
  const history = useQuery({
    queryKey: ["feeds"],
    queryFn: api.localFeeds,
    staleTime: 0,
  });
  const jobs = useQuery({
    queryKey: ["feed-jobs"],
    queryFn: api.feedJobs,
    staleTime: 0,
    refetchInterval: ({ state }) =>
      state.data?.some((j) => !j.finishedAt) ? 750 : false,
  });
  const pick = useMutation({ mutationFn: api.selectFeed, onSuccess: setFile });
  const cancel = useMutation({
    mutationFn: api.cancelFeed,
    onSuccess: () => jobs.refetch(),
  });
  const previous = useRef<string | null>(null);
  useEffect(() => {
    if (!jobs.data) return;
    const key = jobs.data.map((j) => j.id + j.status).join(",");
    const changed = previous.current !== null && previous.current !== key;
    previous.current = key;
    if (changed) {
      void client.invalidateQueries({ queryKey: ["feeds"] });
      void client.invalidateQueries({ queryKey: ["indicators"] });
      void client.invalidateQueries({ queryKey: ["detection"] });
    }
  }, [client, jobs.data]);
  function started(job: FeedJob) {
    setFile(null);
    client.setQueryData<FeedJob[]>(["feed-jobs"], (old) =>
      [job, ...(old ?? []).filter((j) => j.id !== job.id)].slice(0, 100),
    );
    void client.invalidateQueries({ queryKey: ["feed-jobs"] });
  }
  const current = history.data?.find((f) => f.id === selected);
  return (
    <div className="page">
      <PageHeader
        title="Local threat intelligence"
        description="Import indicator assertions from files you select. Remote providers and scheduled sync are disabled."
        actions={
          <Button
            variant="primary"
            disabled={pick.isPending}
            onClick={() => pick.mutate()}
          >
            <Upload size={15} />
            Choose feed
          </Button>
        }
      />
      <div className="panel detection-scan detection-form">
        <strong>Local feed policy</strong>
        <span>
          Normalized duplicates retain their analyst verdict and watchlist
          state. New indicators start as unknown. Review them in{" "}
          <Link className="detection-link" to="/indicators">
            IOC Intelligence
          </Link>
          .
        </span>
        <span className="muted small">
          Use kind and value columns for CSV or JSON indicator objects. STIX
          accepts single-value equality patterns. Each file gets its own history
          entry.
        </span>
      </div>
      <Failure error={pick.error ?? cancel.error} />
      {jobs.isError && (
        <ErrorState error={jobs.error} retry={() => void jobs.refetch()} />
      )}
      {jobs.data
        ?.filter((j, i) => !j.finishedAt || (i === 0 && j.error))
        .map((j) => (
          <div key={j.id} className="panel detection-scan detection-actions">
            <strong>{j.name}</strong>
            <span>{j.status}</span>
            {!j.finishedAt && (
              <>
                <progress
                  aria-label="Feed progress"
                  max={j.total || 1}
                  value={j.total ? j.processed : undefined}
                />
                <span>
                  {j.total
                    ? Math.floor((100 * j.processed) / j.total) + "%"
                    : "Starting…"}
                </span>
                <Button
                  size="sm"
                  disabled={cancel.isPending}
                  onClick={() => cancel.mutate(j.id)}
                >
                  Cancel feed
                </Button>
              </>
            )}
            <Failure error={j.error} />
          </div>
        ))}
      <section className="panel">
        <div className="panel-heading">
          <strong>Import history</strong>
          <span className="muted small">Latest 100 local files</span>
        </div>
        {history.isPending ? (
          <LoadingState />
        ) : history.isError ? (
          <ErrorState
            error={history.error}
            retry={() => void history.refetch()}
          />
        ) : history.data.length ? (
          <DataTable
            label="Local feed history"
            columns={columns}
            data={history.data}
            onSelect={(f) => setSelected(f.id)}
          />
        ) : (
          <EmptyState
            title="No local feeds"
            description="Choose a CSV, JSON or STIX file to review the import settings."
          />
        )}
      </section>
      {file && (
        <Review file={file} close={() => setFile(null)} started={started} />
      )}
      {current && <Detail feed={current} close={() => setSelected(null)} />}
    </div>
  );
}
function Review({
  file,
  started,
  close,
}: {
  file: FileSelection;
  started: (job: FeedJob) => void;
  close: () => void;
}) {
  const [kind, setKind] = useState<FeedKind>(
    /\.csv$/i.test(file.name)
      ? "local_csv"
      : /\.stix$/i.test(file.name)
        ? "stix"
        : "local_json",
  );
  const [name, setName] = useState(file.name.slice(0, 128));
  const submit = useMutation({
    mutationFn: () => api.importFeed(file.id, kind, name.trim()),
    onSuccess: started,
  });
  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open && !submit.isPending) close();
      }}
      title="Review local feed"
      description="The original file stays read-only. Cancellation preserves committed batches."
    >
      <form
        className="detection-form"
        onSubmit={(e) => {
          e.preventDefault();
          if (!submit.isPending && !submit.isError) submit.mutate();
        }}
      >
        <strong>
          {file.name} · {formatBytes(file.size)}
        </strong>
        <label>
          Source name
          <input
            maxLength={128}
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </label>
        <label>
          Feed format
          <select
            value={kind}
            onChange={(e) => setKind(e.target.value as FeedKind)}
          >
            {Object.entries(formats).map(([id, label]) => (
              <option key={id} value={id}>
                {label}
              </option>
            ))}
          </select>
        </label>
        <span className="muted small">
          {kind === "local_csv"
            ? "CSV rows stream in batches of 100."
            : "Structured files support up to 16 MiB and 10,000 entries."}
        </span>
        <Failure error={submit.error} />
        {submit.isError ? (
          <Button type="button" onClick={close}>
            Close and select again
          </Button>
        ) : (
          <Button
            type="submit"
            variant="primary"
            disabled={submit.isPending || !name.trim()}
          >
            Import feed
          </Button>
        )}
      </form>
    </Dialog>
  );
}
function Detail({ feed, close }: { feed: Feed; close: () => void }) {
  const errors = useQuery({
    queryKey: ["feeds", "errors", feed.id, feed.status],
    queryFn: () => api.feedErrors(feed.id),
    gcTime: 0,
  });
  return (
    <Dialog
      open
      side
      title={feed.name}
      description={
        formats[feed.kind] + " · " + feed.status.replaceAll("_", " ")
      }
      onOpenChange={(open) => {
        if (!open) close();
      }}
    >
      <div className="detection-form">
        <strong>{formatNumber(feed.records)} new indicators</strong>
        <p>
          Existing values receive the source attribution without creating
          another indicator.
        </p>
        <Failure error={feed.error} />
        <strong>Record errors · latest 100</strong>
        {errors.isPending ? (
          <LoadingState />
        ) : errors.isError ? (
          <ErrorState
            error={errors.error}
            retry={() => void errors.refetch()}
          />
        ) : errors.data.length ? (
          errors.data.map((e, i) => (
            <div key={i}>
              Record {e.recordNumber} · {e.message}
            </div>
          ))
        ) : (
          <span>No record errors recorded.</span>
        )}
      </div>
    </Dialog>
  );
}
