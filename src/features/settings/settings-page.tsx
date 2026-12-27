import { useQuery } from "@tanstack/react-query";
import { Database, RefreshCw, ShieldCheck } from "lucide-react";
import { api } from "../../services/ipc";
import { formatBytes } from "../../lib/utils";
import { PageHeader } from "../../components/page-header";
import { Button } from "../../components/ui/button";
import { ErrorState, LoadingState } from "../../components/states";
import { DatabaseBackups } from "./database-backups";
export default function SettingsPage() {
  const status = useQuery({
    queryKey: ["database"],
    queryFn: api.databaseStatus,
  });
  return (
    <div className="page">
      <PageHeader
        title="Workspace settings"
        description="Inspect your local database and the current application boundaries."
        actions={
          <Button
            onClick={() => void status.refetch()}
            disabled={status.isFetching}
          >
            <RefreshCw size={15} />
            Check database
          </Button>
        }
      />
      <div className="settings-grid">
        <div className="grid content-start gap-5">
          <section className="panel">
            <div className="panel-heading">
              <div>
                <h2>Local database</h2>
                <p>SQLite persistence and integrity status</p>
              </div>
              <Database size={20} className="text-primary" />
            </div>
            {status.isPending ? (
              <LoadingState />
            ) : status.isError ? (
              <ErrorState
                error={status.error}
                retry={() => void status.refetch()}
              />
            ) : (
              status.data && (
                <dl className="status-list">
                  <div>
                    <dt>Integrity check</dt>
                    <dd
                      className={
                        status.data.healthy ? "text-success" : "text-danger"
                      }
                    >
                      {status.data.healthy ? "Passed" : "Requires attention"}
                    </dd>
                  </div>
                  <div>
                    <dt>Journal mode</dt>
                    <dd>{status.data.journalMode.toUpperCase()}</dd>
                  </div>
                  <div>
                    <dt>Schema version</dt>
                    <dd>{status.data.schemaVersion}</dd>
                  </div>
                  <div>
                    <dt>Storage usage</dt>
                    <dd>{formatBytes(status.data.databaseBytes)}</dd>
                  </div>
                </dl>
              )
            )}
          </section>
          <DatabaseBackups />
        </div>
        <section className="panel">
          <div className="panel-heading">
            <div>
              <h2>Privacy & processing</h2>
              <p>Offline core functionality</p>
            </div>
            <ShieldCheck size={20} className="text-success" />
          </div>
          <div className="privacy-list">
            <div>
              <strong>Local processing</strong>
              <p>
                Imports, normalization, search, and dashboard queries run on
                this device.
              </p>
            </div>
            <div>
              <strong>Native file selection</strong>
              <p>
                Only explicitly selected or dropped files receive temporary
                import grants.
              </p>
            </div>
            <div>
              <strong>External services & AI</strong>
              <p>
                This milestone has no AI or external provider connections. No
                logs are transmitted.
              </p>
            </div>
            <div>
              <strong>Source preservation</strong>
              <p>
                Imported files are read without modification. Evidence chain of
                custody is planned for a later milestone.
              </p>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
