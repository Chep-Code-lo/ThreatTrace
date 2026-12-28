import { useEffect, useRef, useState } from "react";
import { pageGcTime } from "../../app/query-client";
import { Link, useSearchParams } from "react-router-dom";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import type { ColumnDef } from "@tanstack/react-table";
import { FilePlus2 } from "lucide-react";
import { api } from "../../services/ipc";
import { PageHeader } from "../../components/page-header";
import { Button } from "../../components/ui/button";
import { Dialog } from "../../components/ui/dialog";
import { DataTable } from "../../components/data-table";
import { ErrorState, LoadingState, EmptyState } from "../../components/states";
import { formatBytes, formatNumber, formatTime } from "../../lib/utils";
import type { Evidence, EvidenceJob } from "../../types/evidence";
import type { FileSelection } from "../../types/contracts";
import { Failure, Pager } from "../detection/controls";
import "../detection/detection.css";

function integrity(row: Evidence) {
  return row.integrity === null
    ? "Unverified"
    : row.integrity
      ? "Matched SHA-256"
      : "Changed · mismatch";
}
const columns: ColumnDef<Evidence>[] = [
  { header: "Original filename", accessorKey: "originalFilename", size: 225 },
  {
    header: "Last check",
    size: 160,
    cell: ({ row }) => integrity(row.original),
  },
  {
    header: "Size",
    size: 112,
    cell: ({ row }) => formatBytes(row.original.size),
  },
  {
    header: "Acquired",
    size: 175,
    cell: ({ row }) => formatTime(row.original.importedAt),
  },
  { header: "Source", accessorKey: "source", size: 200 },
  {
    header: "SHA-256",
    size: 155,
    cell: ({ row }) => row.original.sha256.slice(0, 16) + "…",
  },
];
const jobsKey = ["evidence", "jobs"];
type Started = (job: EvidenceJob | null) => void;
export default function EvidencePage() {
  const [params, setParams] = useSearchParams();
  const id = params.get("id");
  const caseId = params.get("case");
  const client = useQueryClient();
  const [actor, setActor] = useState("");
  const [term, setTerm] = useState("");
  const [query, setQuery] = useState("");
  const [pages, setPages] = useState<string[]>([]);
  const [selected, setSelected] = useState<FileSelection | null>(null);
  const request = { query, cursor: pages.at(-1) ?? null, limit: 25 };
  const list = useQuery({
    queryKey: ["evidence", "list", request],
    gcTime: pageGcTime(!query && request.cursor === null),
    queryFn: () => api.evidence(request),
    staleTime: 0,
  });
  const jobs = useQuery({
    queryKey: jobsKey,
    queryFn: api.evidenceJobs,
    staleTime: 0,
    refetchInterval: ({ state }) =>
      state.data?.some((j) => !j.finishedAt) ? 750 : false,
  });
  const next = list.data?.nextCursor;
  const latest = useRef<string | null>(null);
  useEffect(() => {
    if (!jobs.data) return;
    const finished = jobs.data
      .filter((j) => j.finishedAt)
      .map((j) => j.id)
      .join(",");
    const changed = latest.current !== null && finished !== latest.current;
    latest.current = finished;
    if (changed) {
      void client.invalidateQueries({ queryKey: ["evidence", "list"] });
      void client.invalidateQueries({ queryKey: ["evidence", "detail"] });
      void client.invalidateQueries({ queryKey: ["cases"] });
      void client.invalidateQueries({ queryKey: ["database"] });
    }
  }, [client, jobs.data]);
  const start: Started = (job) => {
    if (!job) return;
    client.setQueryData<EvidenceJob[]>(jobsKey, (old) =>
      [job, ...(old ?? []).filter((j) => j.id !== job.id)].slice(0, 100),
    );
    void client.invalidateQueries({ queryKey: jobsKey });
  };
  const pick = useMutation({
    mutationFn: api.selectEvidence,
    onSuccess: setSelected,
  });
  const cancel = useMutation({
    mutationFn: api.cancelEvidence,
    onSuccess: () => jobs.refetch(),
  });
  const visible = jobs.data?.filter((j, i) => i < 3 || !j.finishedAt) ?? [];
  return (
    <div className="page">
      <PageHeader
        title="Evidence"
        description="Manage local copies and verify their contents against the acquisition hash."
        actions={
          <Button
            variant="primary"
            disabled={pick.isPending}
            onClick={() => pick.mutate()}
          >
            <FilePlus2 size={15} />
            Select evidence
          </Button>
        }
      />
      {caseId && (
        <div className="panel panel-heading">
          <span>New evidence will link to case {caseId}.</span>
          <Link className="detection-link" to="/evidence">
            Clear case
          </Link>
        </div>
      )}
      <Failure error={pick.error ?? cancel.error} />
      <form
        className="filter-bar"
        onSubmit={(e) => {
          e.preventDefault();
          setPages([]);
          setQuery(term.trim());
        }}
      >
        <input
          aria-label="Evidence search"
          value={term}
          onChange={(e) => setTerm(e.target.value)}
          maxLength={512}
          placeholder="Filename or description"
        />
        <Button type="submit">Search</Button>
      </form>
      {jobs.isError && (
        <ErrorState error={jobs.error} retry={() => void jobs.refetch()} />
      )}
      {visible.length > 0 && (
        <section
          className="panel detection-scan detection-form"
          aria-label="Recent evidence jobs"
        >
          {visible.map((j) => (
            <div key={j.id} className="detection-actions">
              <span>
                {j.name} · {j.status}
              </span>
              <span className="small muted">{formatTime(j.startedAt)}</span>
              {!j.finishedAt && (
                <>
                  <progress
                    aria-label="Evidence progress"
                    max={j.total || 1}
                    value={j.total ? j.processed : undefined}
                  />
                  <Button
                    size="sm"
                    disabled={cancel.isPending}
                    onClick={() => cancel.mutate(j.id)}
                  >
                    Cancel job
                  </Button>
                </>
              )}
              <Failure error={j.error} />
            </div>
          ))}
        </section>
      )}
      <section className="panel">
        {list.isPending ? (
          <LoadingState />
        ) : list.isError ? (
          <ErrorState error={list.error} retry={() => void list.refetch()} />
        ) : (
          <>
            {list.data.items.length ? (
              <DataTable
                columns={columns}
                data={list.data.items}
                label="Evidence inventory"
                onSelect={(row) => setParams({ id: row.id })}
              />
            ) : (
              <EmptyState
                title="No matching evidence"
                description="Select a local file to acquire its read-only source bytes, or adjust the search."
              />
            )}
            <div className="panel-heading">
              <span>
                {formatNumber(list.data.total)} evidence{" "}
                {list.data.total === 1 ? "record" : "records"}
              </span>
              <Pager
                back={
                  pages.length ? () => setPages(pages.slice(0, -1)) : undefined
                }
                next={next ? () => setPages([...pages, next]) : undefined}
              />
            </div>
          </>
        )}
      </section>
      {selected && (
        <Acquire
          file={selected}
          actor={actor}
          caseId={caseId}
          close={() => setSelected(null)}
          started={(name, job) => {
            setActor(name);
            setSelected(null);
            start(job);
          }}
        />
      )}
      {id && (
        <Inspect
          key={id}
          id={id}
          actor={actor}
          setActor={setActor}
          close={() => setParams({}, { replace: true })}
          started={start}
          jobs={visible}
        />
      )}
    </div>
  );
}

function Acquire({
  file,
  caseId,
  actor,
  close,
  started,
}: {
  file: FileSelection;
  caseId: string | null;
  actor: string;
  close: () => void;
  started: (actor: string, job: EvidenceJob) => void;
}) {
  const [name, setName] = useState(actor);
  const [source, setSource] = useState("");
  const [description, setDescription] = useState("");
  const submit = useMutation({
    mutationFn: () =>
      api.acquireEvidence(file.id, {
        actor: name.trim(),
        source: source.trim(),
        description,
        investigationId: caseId,
      }),
    onSuccess: (job) => started(name.trim(), job),
  });
  return (
    <Dialog
      open
      onOpenChange={(open) => {
        if (!open && !submit.isPending) close();
      }}
      title="Acquire evidence"
      description="The original stays untouched. A managed copy and its SHA-256 will be stored locally."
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
        {caseId && <span>Link to case {caseId}</span>}
        <label>
          Acquiring analyst
          <input
            required
            maxLength={256}
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </label>
        <label>
          Evidence source
          <input
            required
            maxLength={1024}
            value={source}
            onChange={(e) => setSource(e.target.value)}
          />
        </label>
        <label>
          Description
          <textarea
            maxLength={32768}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </label>
        <Failure error={submit.error} />
        {submit.isError ? (
          <Button type="button" onClick={close}>
            Close and select again
          </Button>
        ) : (
          <Button
            type="submit"
            variant="primary"
            disabled={submit.isPending || !source.trim() || !name.trim()}
          >
            Copy and hash
          </Button>
        )}
      </form>
    </Dialog>
  );
}

function Inspect({
  id,
  actor,
  setActor,
  close,
  started,
  jobs,
}: {
  id: string;
  actor: string;
  setActor: (v: string) => void;
  close: () => void;
  started: Started;
  jobs: EvidenceJob[];
}) {
  const [name, setName] = useState(actor);
  const [opened, setOpened] = useState(false);
  const detail = useQuery({
    queryKey: ["evidence", "detail", id, actor],
    queryFn: () => api.inspectEvidence(id, actor),
    enabled: opened,
    gcTime: 0,
    refetchOnWindowFocus: false,
  });
  const verify = useMutation({
    mutationFn: () => api.verifyEvidence(id, actor),
    onSuccess: started,
  });
  const save = useMutation({
    mutationFn: (manifest: boolean) => api.exportEvidence(id, actor, manifest),
    onSuccess: started,
  });
  const row = detail.data?.detail.evidence;
  const active = jobs.filter((j) => !j.finishedAt);
  const busy = verify.isPending || save.isPending || active.length > 0;
  const checked = detail.data?.availability === "available";
  return (
    <Dialog
      open
      side
      title={row?.originalFilename ?? "Evidence inspection"}
      description={"Evidence ID · " + id}
      onOpenChange={(open) => {
        if (!open) close();
      }}
    >
      {!opened ? (
        <form
          className="detection-form"
          onSubmit={(e) => {
            e.preventDefault();
            if (name.trim()) {
              setActor(name.trim());
              setOpened(true);
            }
          }}
        >
          <label>
            Reviewing analyst
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              maxLength={256}
            />
          </label>
          <p>Opening the record writes an access audit entry.</p>
          <Button type="submit" variant="primary" disabled={!name.trim()}>
            Inspect evidence
          </Button>
        </form>
      ) : detail.isPending ? (
        <LoadingState />
      ) : detail.isError ? (
        <ErrorState error={detail.error} retry={() => void detail.refetch()} />
      ) : (
        row && (
          <div className="detection-form">
            <strong>
              Managed file · {detail.data.availability.replace("_", " ")}
            </strong>
            <span>
              Last check · {integrity(row)}{" "}
              {row.lastVerifiedAt && formatTime(row.lastVerifiedAt)}
            </span>
            <div>
              <span className="small-label">Acquisition SHA-256</span>
              <pre className="raw-view">{row.sha256}</pre>
            </div>
            <span>
              {formatBytes(row.size)} · {formatTime(row.importedAt)} ·{" "}
              {row.source}
            </span>
            {row.description && <p>{row.description}</p>}
            <p className="muted">
              File availability checks size only. Verify SHA-256 to check the
              managed bytes. The original is outside the workspace.
            </p>
            <div className="detection-actions">
              <Button
                variant="primary"
                disabled={busy}
                onClick={() => verify.mutate()}
              >
                Verify SHA-256
              </Button>
              <Button
                disabled={busy || !checked}
                onClick={() => save.mutate(false)}
              >
                Export verified copy
              </Button>
              <Button disabled={busy} onClick={() => save.mutate(true)}>
                Export manifest
              </Button>
            </div>
            {active.map((j) => (
              <div role="status" key={j.id}>
                {j.name} · {j.status} · {formatBytes(j.processed)} /{" "}
                {formatBytes(j.total)}. Close this drawer to cancel.
              </div>
            ))}
            <Failure
              error={
                verify.error ??
                save.error ??
                jobs.find(
                  (j) =>
                    j.error &&
                    (j.id === verify.data?.id || j.id === save.data?.id),
                )?.error
              }
            />
            <Link
              className="detection-link"
              to={
                "/investigations?kind=evidence&item=" + encodeURIComponent(id)
              }
            >
              Link evidence to a case ↗
            </Link>
            {detail.data.cases.map((c) => (
              <Link
                className="detection-link"
                key={c}
                to={"/investigations?id=" + encodeURIComponent(c)}
              >
                Case {c}
              </Link>
            ))}
            <strong>
              Chain of custody · {detail.data.detail.custodyTotal}
            </strong>
            {detail.data.detail.custodyTotal > 100 && (
              <span>
                Showing the latest 100 entries. Export the manifest for complete
                history.
              </span>
            )}
            {detail.data.detail.custody.map((c) => (
              <details key={c.id}>
                <summary>
                  {c.operation.replaceAll("_", " ")} · {formatTime(c.timestamp)}{" "}
                  · {c.actor}
                </summary>
                <pre className="raw-view">{c.details}</pre>
              </details>
            ))}
          </div>
        )
      )}
    </Dialog>
  );
}
