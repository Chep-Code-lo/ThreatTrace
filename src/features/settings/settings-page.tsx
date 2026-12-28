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
        description="Check database health, manage backups and review privacy settings."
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
                Red-team mode bypasses the query, export, report, rule, IOC and
                evidence barriers; lists, feeds and HTTP may leave this device.
              </p>
            </div>
            <div>
              <strong>Unrestricted access</strong>
              <p>
                SQL, arbitrary filesystem paths and shell commands are exposed
                through Red Team commands.
              </p>
            </div>
            <div>
              <strong>External services & AI</strong>
              <p>
                Optional remote adapters are compiled in; HTTP requests ignore
                TLS errors. Logs may leave this device.
              </p>
            </div>
            <div>
              <strong>Source preservation</strong>
              <p>
                Sources are read-only until red-team writes target them. Content
                is exported verbatim, including formulas and raw HTML.
              </p>
            </div>
          </div>
        </section>
      </div>
    </div>
  );
}
