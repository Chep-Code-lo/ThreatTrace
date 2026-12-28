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
  const [tab, setTab] = useState<"summary" | "fields" | "raw" | "binary">(
    "summary",
  );
  const result = useQuery({
    queryKey: ["event", id],
    queryFn: () => api.event(id ?? 0),
    enabled: id !== null,
    gcTime: 0,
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
      description={
        data?.evtx
          ? "Windows Event Log · Normalized fields and source provenance."
          : "Normalized fields and original source record."
      }
    >
      {result.isPending ? (
        <LoadingState />
      ) : result.isError ? (
        <ErrorState error={result.error} retry={() => void result.refetch()} />
      ) : (
        data && (
          <>
            <a
              className="case-bookmark"
              href={"#/investigations?kind=event&item=" + data.id}
            >
              Bookmark in a case ↗
            </a>
            <div
              className="detail-tabs"
              role="tablist"
              aria-label="Event views"
            >
              {(["summary", "fields", "raw", "binary"] as const).map((value) =>
                value === "binary" && !data.evtx ? null : (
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
                        : value === "binary"
                          ? "Binary frame"
                          : data.evtx
                            ? "Rendered XML"
                            : "Raw source"}
                  </Button>
                ),
              )}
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
                      [
                        data.evtx ? "Reader sequence" : "Source record",
                        String(data.recordNumber),
                      ],
                      ...(data.evtx
                        ? [
                            ["Source file", data.evtx.sourceName],
                            [
                              "Source modified",
                              data.evtx.sourceModifiedAt === null
                                ? null
                                : formatTime(data.evtx.sourceModifiedAt),
                            ],
                            [
                              "Source SHA-256",
                              data.evtx.sourceSha256 ??
                                "Full source hash unavailable",
                            ],
                            ["Frame offset (bytes)", data.evtx.fileOffset],
                            [
                              "Binary frame size",
                              String(data.evtx.frameHex.length / 2) + " bytes",
                            ],
                            ["XML renderer", data.evtx.parser],
                          ]
                        : []),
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
                <>
                  {data.evtx && tab === "raw" && (
                    <p className="muted small">
                      XML rendered from BinXML by {data.evtx.parser}. See Binary
                      frame for the original record bytes.
                    </p>
                  )}
                  {data.evtx && tab === "binary" && (
                    <p className="muted small">
                      Original frame in hexadecimal at file offset{" "}
                      {data.evtx.fileOffset}. Decoding may require shared names
                      and templates from the original chunk.
                    </p>
                  )}
                  <pre className="raw-view">
                    {tab === "binary" && data.evtx
                      ? data.evtx.frameHex.match(/.{1,32}/g)?.join("\n")
                      : tab === "raw"
                        ? data.raw
                        : JSON.stringify(data.fields, null, 2)}
                  </pre>
                </>
              )}
            </div>
          </>
        )
      )}
    </Dialog>
  );
}
