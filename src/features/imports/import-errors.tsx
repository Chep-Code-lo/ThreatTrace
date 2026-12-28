import { useQuery } from "@tanstack/react-query";
import { api } from "../../services/ipc";
import type { ImportJob } from "../../types/contracts";
import { formatNumber, formatTime } from "../../lib/utils";
import { Dialog } from "../../components/ui/dialog";
import { ErrorState, LoadingState } from "../../components/states";
export function ImportErrors({
  job,
  onClose,
}: {
  job: ImportJob | null;
  onClose: () => void;
}) {
  const errors = useQuery({
    queryKey: ["import-errors", job?.id, job?.finishedAt],
    queryFn: () => api.importErrors(job?.id ?? ""),
    enabled: !!job && job.failed > 0,
  });
  return (
    <Dialog
      open={job !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      title="Import details"
      description={
        job
          ? `${job.name} · ${job.format.toUpperCase()}`
          : "Import record provenance and errors."
      }
    >
      {job && (
        <>
          <dl className="detail-list">
            <div>
              <dt>Status</dt>
              <dd>{job.status.replaceAll("_", " ")}</dd>
            </div>
            <div>
              <dt>Import ID</dt>
              <dd>{job.id}</dd>
            </div>
            <div>
              <dt>Started</dt>
              <dd>{formatTime(job.startedAt)}</dd>
            </div>
            {job.format === "evtx" && (
              <>
                <div>
                  <dt>Source modified</dt>
                  <dd>
                    {job.sourceModifiedAt === null
                      ? "Unavailable"
                      : formatTime(job.sourceModifiedAt)}
                  </dd>
                </div>
                <div>
                  <dt>Source SHA-256</dt>
                  <dd>
                    {job.sourceSha256 ??
                      "Unavailable until a full read completes"}
                  </dd>
                </div>
              </>
            )}
            <div>
              <dt>Imported</dt>
              <dd>{formatNumber(job.imported)}</dd>
            </div>
            <div>
              <dt>Duplicates skipped</dt>
              <dd>{formatNumber(job.duplicates)}</dd>
            </div>
            <div>
              <dt>Record errors</dt>
              <dd>{formatNumber(job.failed)}</dd>
            </div>
          </dl>
          {job.error && (
            <p className="inline-error" role="alert">
              {job.error}
            </p>
          )}
          {job.failed > 0 ? (
            errors.isPending ? (
              <LoadingState />
            ) : errors.isError ? (
              <ErrorState
                error={errors.error}
                retry={() => void errors.refetch()}
              />
            ) : (
              <div className="record-errors">
                <h3>Malformed records</h3>
                <p className="muted small">
                  Showing {errors.data?.length ?? 0} stored errors in this
                  bounded view. Original records are not silently discarded.
                </p>
                {errors.data?.map((error, index) => (
                  <article key={`${error.recordNumber}-${index}`}>
                    <strong>Record {error.recordNumber}</strong>
                    <p>{error.message}</p>
                    <pre>{error.rawExcerpt}</pre>
                  </article>
                ))}
              </div>
            )
          ) : (
            <p className="muted">No malformed records were reported.</p>
          )}
        </>
      )}
    </Dialog>
  );
}
