import { useMemo, useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { FileInput, FileText, RefreshCw, Upload, X } from "lucide-react";
import type { ColumnDef } from "@tanstack/react-table";
import { api } from "../../services/ipc";
import { useImportStore } from "../../stores/import-store";
import { activeJob, useImportJobs } from "../../hooks/use-import-jobs";
import {
  importFormats,
  type FileSelection,
  type ImportJob,
} from "../../types/contracts";
import { formatBytes, formatNumber, formatTime } from "../../lib/utils";
import { PageHeader } from "../../components/page-header";
import { Button } from "../../components/ui/button";
import { DataTable } from "../../components/data-table";
import { EmptyState, ErrorState, LoadingState } from "../../components/states";
import { ImportReview } from "./import-review";
import { ImportErrors } from "./import-errors";
export default function ImportsPage() {
  const [reviewFile, setReviewFile] = useState<FileSelection | null>(null);
  const [selectedJob, setSelectedJob] = useState<ImportJob | null>(null);
  const files = useImportStore((state) => state.files);
  const queue = useImportStore((state) => state.queue);
  const queueError = useImportStore((state) => state.queueError);
  const jobs = useImportJobs();
  const client = useQueryClient();
  const select = useMutation({
    mutationFn: api.selectFiles,
    onSuccess: (files) => useImportStore.getState().addFiles(files),
  });
  const cancel = useMutation({
    mutationFn: api.cancelImport,
    onSuccess: () => client.invalidateQueries({ queryKey: ["imports"] }),
  });
  const columns = useMemo<ColumnDef<ImportJob>[]>(
    () => [
      {
        accessorKey: "name",
        header: "File / format",
        size: 260,
        cell: (info) => (
          <div className="file-cell">
            <FileText size={17} />
            <div>
              <strong className="truncate" title={info.row.original.name}>
                {info.row.original.name}
              </strong>
              <span>
                {info.row.original.format.toUpperCase()} ·{" "}
                {formatBytes(info.row.original.totalBytes)}
              </span>
            </div>
          </div>
        ),
      },
      {
        accessorKey: "startedAt",
        header: "Started",
        size: 180,
        cell: (info) => (
          <span className="mono small">
            {formatTime(info.row.original.startedAt)}
          </span>
        ),
      },
      {
        accessorKey: "status",
        header: "Status / progress",
        size: 220,
        cell: (info) => {
          const job = info.row.original;
          const progress = Math.min(
            100,
            job.totalBytes
              ? (job.bytesRead / job.totalBytes) * 100
              : activeJob(job)
                ? 0
                : 100,
          );
          return (
            <div className="job-progress">
              <span className={`job-status status-${job.status}`}>
                {job.status.replaceAll("_", " ")}
              </span>
              {activeJob(job) && (
                <progress
                  value={progress}
                  max={100}
                  aria-label={`Import progress for ${job.name}`}
                />
              )}
            </div>
          );
        },
      },
      {
        accessorKey: "imported",
        header: "Imported",
        size: 100,
        cell: (info) => formatNumber(info.row.original.imported),
      },
      {
        accessorKey: "duplicates",
        header: "Duplicates",
        size: 100,
        cell: (info) => (
          <span className="muted">
            {formatNumber(info.row.original.duplicates)}
          </span>
        ),
      },
      {
        accessorKey: "failed",
        header: "Errors",
        size: 90,
        cell: (info) => (
          <span className={info.row.original.failed ? "text-danger" : "muted"}>
            {formatNumber(info.row.original.failed)}
          </span>
        ),
      },
      {
        id: "actions",
        header: "",
        size: 95,
        cell: (info) =>
          activeJob(info.row.original) ? (
            <Button
              size="sm"
              variant="ghost"
              disabled={cancel.isPending}
              onClick={(e) => {
                e.stopPropagation();
                cancel.mutate(info.row.original.id);
              }}
            >
              Cancel
            </Button>
          ) : (
            <span className="muted small">Details ↗</span>
          ),
      },
    ],
    [cancel],
  );
  return (
    <div className="page">
      <PageHeader
        title="Import History"
        description="Bring local logs into your workspace with a traceable, streaming import."
        actions={
          <>
            <Button
              onClick={() => void jobs.refetch()}
              disabled={jobs.isFetching}
            >
              <RefreshCw size={15} />
              Refresh
            </Button>
            <Button
              variant="primary"
              onClick={() => select.mutate()}
              disabled={select.isPending}
            >
              <FileInput size={16} />
              {select.isPending ? "Selecting…" : "Select files"}
            </Button>
          </>
        }
      />
      <div className="import-dropzone">
        <div className="dropzone-icon">
          <Upload size={26} />
        </div>
        <div>
          <h2>Import security logs</h2>
          <p>
            Select one or more files, or drop them onto the desktop window.
            Preview records and confirm field mapping before import.
          </p>
          <div className="format-chips">
            {importFormats.map((format) => (
              <span key={format}>{format.toUpperCase()}</span>
            ))}
          </div>
        </div>
        <Button onClick={() => select.mutate()} disabled={select.isPending}>
          Browse files
        </Button>
      </div>
      {select.isError && (
        <div className="inline-error" role="alert">
          {select.error.message}
        </div>
      )}
      {cancel.isError && (
        <div className="inline-error" role="alert">
          {cancel.error.message}
        </div>
      )}
      {files.length > 0 && (
        <section className="panel selection-panel">
          <div className="panel-heading">
            <div>
              <h2>
                Files ready for review{" "}
                <span className="count-badge">{files.length}</span>
              </h2>
              <p>Review each file before it enters the import queue.</p>
            </div>
          </div>
          <div className="selected-files">
            {files.map((file) => (
              <div key={file.id}>
                <FileText size={19} />
                <span>
                  <strong>{file.name}</strong>
                  <small>{formatBytes(file.size)}</small>
                </span>
                <Button
                  size="sm"
                  variant="primary"
                  onClick={() => setReviewFile(file)}
                >
                  Preview & map
                </Button>
                <Button
                  size="icon"
                  variant="ghost"
                  aria-label={`Remove ${file.name}`}
                  onClick={() => useImportStore.getState().removeFile(file.id)}
                >
                  <X size={15} />
                </Button>
              </div>
            ))}
          </div>
        </section>
      )}
      {queue.length > 0 && (
        <div className="queue-banner" role="status">
          <span>
            {queue.length} reviewed {queue.length === 1 ? "file" : "files"}{" "}
            queued · {jobs.data?.filter(activeJob).length ?? 0} active imports
          </span>
          <Button
            size="sm"
            variant="ghost"
            onClick={() => useImportStore.getState().clearQueue()}
          >
            Clear waiting queue
          </Button>
        </div>
      )}
      {queueError && (
        <div className="inline-error" role="alert">
          <p>{queueError}</p>
          <Button
            size="sm"
            onClick={() => {
              useImportStore.getState().setQueueError(null);
              void jobs.refetch();
            }}
          >
            Retry queue
          </Button>
        </div>
      )}
      <section className="panel">
        <div className="panel-heading">
          <div>
            <h2>Import jobs</h2>
            <p>Committed records remain available if an import is cancelled.</p>
          </div>
          <span className="small-label">
            {jobs.data?.filter(activeJob).length ?? 0} RUNNING
          </span>
        </div>
        {jobs.isPending ? (
          <LoadingState label="Loading persistent import history…" />
        ) : jobs.isError ? (
          <ErrorState error={jobs.error} retry={() => void jobs.refetch()} />
        ) : jobs.data?.length ? (
          <DataTable
            data={jobs.data}
            columns={columns}
            label="Import history"
            onSelect={(job) => setSelectedJob(job)}
            height={420}
          />
        ) : (
          <EmptyState
            title="No imports yet"
            description="Choose your first local log file to begin. Import results and record errors are stored in SQLite."
          />
        )}
      </section>
      <p className="scope-note">
        Unknown timestamps remain unknown. Raw source records and row numbers
        are retained for traceability.
      </p>
      <ImportReview file={reviewFile} onClose={() => setReviewFile(null)} />
      <ImportErrors
        job={
          selectedJob
            ? (jobs.data?.find((job) => job.id === selectedJob.id) ??
              selectedJob)
            : null
        }
        onClose={() => setSelectedJob(null)}
      />
    </div>
  );
}
