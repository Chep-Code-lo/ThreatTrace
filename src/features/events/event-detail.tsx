import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../services/ipc";
import { formatTime } from "../../lib/utils";
import { Dialog } from "../../components/ui/dialog";
import { Button } from "../../components/ui/button";
import { ErrorState, LoadingState } from "../../components/states";
import { SeverityBadge } from "../../components/severity-badge";
export function EventDetailPanel({
  id,
  onClose,
}: {
  id: number | null;
  onClose: () => void;
}) {
  const [tab, setTab] = useState<"summary" | "fields" | "raw">("summary");
  const result = useQuery({
    queryKey: ["event", id],
    queryFn: () => api.event(id ?? 0),
    enabled: id !== null,
  });
  const data = result.data;
  return (
    <Dialog
      open={id !== null}
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
      side
      title={`Event #${id ?? ""}`}
      description="Normalized fields and original source record."
    >
      {result.isPending ? (
        <LoadingState />
      ) : result.isError ? (
        <ErrorState error={result.error} retry={() => void result.refetch()} />
      ) : (
        data && (
          <>
            <div
              className="detail-tabs"
              role="tablist"
              aria-label="Event views"
            >
              {(["summary", "fields", "raw"] as const).map((value) => (
                <Button
                  key={value}
                  role="tab"
                  aria-selected={tab === value}
                  variant={tab === value ? "primary" : "ghost"}
                  onClick={() => setTab(value)}
                >
                  {value === "summary"
                    ? "Overview"
                    : value === "fields"
                      ? "Fields"
                      : "Raw source"}
                </Button>
              ))}
            </div>
            <div role="tabpanel">
              {tab === "summary" ? (
                <>
                  <div className="detail-message">
                    <SeverityBadge severity={data.severity} />
                    <p>{data.message || "No message field was provided."}</p>
                  </div>
                  <dl className="detail-list">
                    {[
                      [
                        "Event timestamp",
                        data.timestamp === null
                          ? "Not provided"
                          : new Date(data.timestamp).toISOString(),
                      ],
                      ["Ingested", formatTime(data.ingestedAt)],
                      ["Source", data.source],
                      ["Host", data.host],
                      ["User", data.user],
                      ["Event type", data.eventType],
                      ["Source IP", data.sourceIp],
                      ["Destination IP", data.destinationIp],
                      ["Import job", data.importJobId],
                      ["Source record", String(data.recordNumber)],
                      ["Deduplication SHA-256", data.fingerprint],
                    ].map(([label, value]) => (
                      <div key={label}>
                        <dt>{label}</dt>
                        <dd>{value ?? "Not provided"}</dd>
                      </div>
                    ))}
                  </dl>
                </>
              ) : (
                <pre className="raw-view">
                  {tab === "raw"
                    ? data.raw
                    : JSON.stringify(data.fields, null, 2)}
                </pre>
              )}
            </div>
          </>
        )
      )}
    </Dialog>
  );
}
