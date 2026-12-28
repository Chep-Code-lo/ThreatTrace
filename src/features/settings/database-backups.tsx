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
  const [selected, setSelected] = useState<
    (FileSelection & { full: boolean }) | null
  >(null);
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
    mutationFn: (full: boolean) =>
      full ? api.backupWorkspace() : api.backupDatabase(),
    onSuccess: track,
  });
  const choose = useMutation({
    mutationFn: (full: boolean) =>
      full ? api.selectWorkspaceBackup() : api.selectDatabaseBackup(),
    onSuccess: (file, full) => setSelected(file ? { ...file, full } : null),
  });
  const restore = useMutation({
    mutationFn: (file: FileSelection & { full: boolean }) =>
      file.full
        ? api.restoreWorkspace(file.id, true)
        : api.restoreDatabase(file.id, true),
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
  const label =
    job?.kind === "workspace_restore"
      ? "Workspace restore"
      : job?.kind === "workspace_backup"
        ? "Full workspace backup"
        : job?.kind === "restore"
          ? "Restore"
          : "Backup";
  return (
    <section className="panel" aria-label="Database backups">
      <div className="panel-heading">
        <div>
          <h2>Backup & restore</h2>
          <p>Save the database alone or include managed evidence</p>
        </div>
        <Archive size={20} className="text-primary" />
      </div>
      <div className="privacy-list">
        <div>
          <h3 className="mb-2 text-sm font-semibold">
            Database backup · .ttbackup
          </h3>
          <p className="!mt-0">
            This unencrypted backup contains the database only, including raw
            events, evidence metadata and custody history. Store it securely.
            Original logs and managed evidence files are excluded.
          </p>
          <details className="mt-3 text-xs">
            <summary className="cursor-pointer">
              How to preserve managed evidence
            </summary>
            <p>
              Finish active jobs, create the database backup and close
              ThreatTrace. Copy the matching evidence directory from the
              application data folder to secure storage. Keep its filenames
              unchanged and preserve original logs separately.
            </p>
            <p>
              For individual items, use Export verified copy and Export manifest
              in Evidence. After restoring a database, verify the managed files
              against their recorded SHA-256 before relying on them.
            </p>
          </details>
          <div className="mt-4 flex flex-wrap gap-2">
            <Button
              variant="primary"
              disabled={disabled}
              onClick={() => {
                clearErrors();
                backup.mutate(false);
              }}
            >
              <Download size={15} /> Create backup
            </Button>
            <Button
              disabled={disabled}
              onClick={() => {
                clearErrors();
                choose.mutate(false);
              }}
            >
              <History size={15} /> Restore backup
            </Button>
          </div>
          <div className="mt-5 border-t border-border pt-4">
            <h3 className="text-sm font-semibold">
              Full workspace · .ttworkspace
            </h3>
            <p>
              Includes the database and SHA-256 verified managed evidence,
              cases, custody history, local intelligence and rule versions. This
              backup is unencrypted. Store it securely and keep original source
              logs separately.
            </p>
            <div className="mt-4 flex flex-wrap gap-2">
              <Button
                disabled={disabled}
                onClick={() => {
                  clearErrors();
                  backup.mutate(true);
                }}
              >
                <Download size={15} /> Full workspace backup
              </Button>
              <Button
                disabled={disabled}
                onClick={() => {
                  clearErrors();
                  choose.mutate(true);
                }}
              >
                <History size={15} /> Restore full workspace
              </Button>
            </div>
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
              {job.kind === "workspace_backup"
                ? "Full workspace backup saved."
                : job.kind === "workspace_restore"
                  ? "Workspace restored and managed evidence verified."
                  : job.kind === "backup"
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
        title={
          selected?.full
            ? "Replace this workspace?"
            : "Replace this workspace database?"
        }
        description={
          selected?.full
            ? "Restoring replaces the active database and switches to the verified evidence in this backup. Changes since the backup will be lost. Back up the current workspace first. Earlier managed files are retained on disk. Only restore backups you trust."
            : "Restoring replaces all current records and settings. Changes made since the backup will be lost. Back up this database first and preserve its evidence directory separately. Restoring does not copy or replace managed evidence files."
        }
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
                onClick={() => restore.mutate(selected)}
              >
                {selected.full ? "Replace workspace" : "Replace database"}
              </Button>
            </div>
          </>
        )}
      </Dialog>
    </section>
  );
}
