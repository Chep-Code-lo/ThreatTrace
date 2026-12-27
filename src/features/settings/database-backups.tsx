import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Archive, Download, History } from "lucide-react";
import { Button } from "../../components/ui/button";
import { Dialog } from "../../components/ui/dialog";
import {
  databaseJobKey,
  isDatabaseBusy,
  useDatabaseJob,
} from "../../hooks/use-database-job";
import { formatBytes } from "../../lib/utils";
import { api, desktopAvailable, errorMessage } from "../../services/ipc";
import { useImportStore } from "../../stores/import-store";
import type { DatabaseJob, FileSelection } from "../../types/contracts";

export function DatabaseBackups() {
  const client = useQueryClient();
  const [selected, setSelected] = useState<FileSelection | null>(null);
  const queued = useImportStore(
    (state) => state.starting || state.queue.length > 0,
  );
  const status = useDatabaseJob();
  const job = status.data;
  const busy = isDatabaseBusy(job);
  const cancel = useMutation({ mutationFn: api.cancelDatabaseJob });
  async function track(started: DatabaseJob | null) {
    if (!started) return;
    await client.cancelQueries({ queryKey: databaseJobKey });
    client.setQueryData(databaseJobKey, started);
  }
  const backup = useMutation({
    mutationFn: api.backupDatabase,
    onSuccess: track,
  });
  const choose = useMutation({
    mutationFn: api.selectDatabaseBackup,
    onSuccess: setSelected,
  });
  const restore = useMutation({
    mutationFn: (id: string) => api.restoreDatabase(id, true),
    onSuccess: track,
    onSettled: () => setSelected(null),
  });
  const disabled =
    !desktopAvailable() ||
    status.isPending ||
    busy ||
    queued ||
    backup.isPending ||
    choose.isPending ||
    restore.isPending;
  const error =
    backup.error ??
    choose.error ??
    restore.error ??
    cancel.error ??
    status.error;
  function clearErrors() {
    backup.reset();
    choose.reset();
    restore.reset();
    cancel.reset();
  }
  const label = job?.kind === "restore" ? "Restore" : "Backup";
  return (
    <section className="panel" aria-label="Database backups">
      <div className="panel-heading">
        <div>
          <h2>Backup & restore</h2>
          <p>Save or replace the local SQLite database</p>
        </div>
        <Archive size={20} className="text-primary" />
      </div>
      <div className="privacy-list">
        <div>
          <p className="!mt-0">
            Backups contain unencrypted workspace data. Store them securely.
            Original logs and managed evidence files are separate.
          </p>
          <div className="mt-4 flex flex-wrap gap-2">
            <Button
              variant="primary"
              disabled={disabled}
              onClick={() => {
                clearErrors();
                backup.mutate();
              }}
            >
              <Download size={15} /> Create backup
            </Button>
            <Button
              disabled={disabled}
              onClick={() => {
                clearErrors();
                choose.mutate();
              }}
            >
              <History size={15} /> Restore backup
            </Button>
          </div>
          {queued && (
            <p>Finish or clear the import queue before database maintenance.</p>
          )}
          {busy && job && (
            <div className="job-progress mt-3" role="status">
              <span>
                {cancel.isSuccess
                  ? "Cancellation requested…"
                  : label + " in progress…"}
              </span>
              <progress
                aria-label={label + " progress"}
                max={job.total || 1}
                value={job.total ? job.processed : undefined}
              />
              <Button
                size="sm"
                disabled={cancel.isPending || cancel.isSuccess}
                onClick={() => cancel.mutate(job.id)}
              >
                Cancel operation
              </Button>
            </div>
          )}
          {error && (
            <div className="inline-error mt-3" role="alert">
              {errorMessage(error)}
              {status.isError && (
                <Button size="sm" onClick={() => void status.refetch()}>
                  Retry status
                </Button>
              )}
            </div>
          )}
          {!error && job?.status === "failed" && (
            <div className="inline-error mt-3" role="alert">
              {job.error ?? label + " failed."}
            </div>
          )}
          {!error && job?.status === "cancelled" && (
            <p role="status">{label} cancelled.</p>
          )}
          {!error && job?.status === "completed" && (
            <div role="status" className="inline-message">
              {job.kind === "backup"
                ? "Database backup saved."
                : "Database restored. Verify managed evidence files before use."}
            </div>
          )}
        </div>
      </div>
      <Dialog
        open={selected !== null}
        onOpenChange={(open) => {
          if (!open && !restore.isPending) setSelected(null);
        }}
        title="Replace this workspace database?"
        description="Restoring replaces all current records and settings. Changes made since the backup will be lost. Create a backup of this workspace first if you need to keep them."
      >
        {selected && (
          <>
            <div className="mb-5 break-all text-sm">
              <bdi>{selected.name}</bdi> · {formatBytes(selected.size)}
            </div>
            <div className="flex flex-wrap justify-end gap-2">
              <Button
                disabled={restore.isPending}
                onClick={() => setSelected(null)}
              >
                Cancel
              </Button>
              <Button
                variant="danger"
                disabled={disabled}
                onClick={() => restore.mutate(selected.id)}
              >
                Replace database
              </Button>
            </div>
          </>
        )}
      </Dialog>
    </section>
  );
}
