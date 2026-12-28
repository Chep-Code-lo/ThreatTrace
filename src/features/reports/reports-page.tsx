import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Download, FileText } from "lucide-react";
import { PageHeader } from "../../components/page-header";
import { Button } from "../../components/ui/button";
import { ErrorState, LoadingState, EmptyState } from "../../components/states";
import { api } from "../../services/ipc";
import { formatTime, formatNumber, fromLocalInput } from "../../lib/utils";
import {
  severities,
  type EventQuery,
  type Severity,
} from "../../types/contracts";
import {
  reportKinds,
  type ReportFormat,
  type ReportKind,
  type ReportDocument,
  type ReportRequest,
  type ReportJob,
} from "../../types/reports";
import { Failure } from "../detection/controls";
import { RecordPicker } from "./record-picker";
import "../detection/detection.css";
import "./reports.css";

function Preview({ document }: { document: ReportDocument }) {
  return (
    <div className="detection-form">
      <div className="detection-actions">
        <strong>{document.title}</strong>
        <span className="muted small">
          {formatTime(document.generatedAt)} ·{" "}
          {document.analyst || "Analyst unspecified"}
        </span>
      </div>
      <span className="muted small">
        Sample of up to 25 rows per section. Export reads the current database
        again.
      </span>
      {document.sections.map((section) => (
        <section key={section.title}>
          <h3>{section.title}</h3>
          {section.rows.length === 0 && (
            <p className="muted">No rows in this preview.</p>
          )}
          {section.rows.map((row, index) => (
            <div className="report-row" key={index}>
              <span>{row.label}</span>
              <div>
                {row.value}
                {row.reference && <code>{row.reference}</code>}
              </div>
            </div>
          ))}
        </section>
      ))}
      <section>
        <h3>Limitations</h3>
        {document.limitations.map((note) => (
          <p key={note} className="muted small">
            {note}
          </p>
        ))}
      </section>
    </div>
  );
}

export default function ReportsPage() {
  const client = useQueryClient();
  const [kind, setKind] = useState<ReportKind>("overview");
  const [format, setFormat] = useState<ReportFormat>("json");
  const [title, setTitle] = useState<string>(reportKinds.overview);
  const [analyst, setAnalyst] = useState("");
  const [limit, setLimit] = useState("100");
  const [query, setQuery] = useState("");
  const [severity, setSeverity] = useState<Severity | "">("");
  const [source, setSource] = useState("");
  const [from, setFrom] = useState("");
  const [to, setTo] = useState("");
  const [id, setId] = useState("");
  const events = kind === "overview" || kind === "detection";
  const filtered = events || kind === "attack";
  const limited = events || kind === "ioc" || kind === "evidence_inventory";
  const cases =
    kind === "investigation" || kind === "timeline" || kind === "incident";
  const evidence = kind === "evidence";
  const scope: EventQuery = {
    query: events ? query.trim() : "",
    severity: filtered && severity ? [severity] : [],
    source: filtered && source.trim() ? source.trim() : null,
    from: filtered ? fromLocalInput(from) : null,
    to: filtered ? fromLocalInput(to) : null,
    direction: "desc",
    limit: 0,
    cursor: null,
  };
  const request: ReportRequest = {
    title: title.trim(),
    analyst: analyst.trim(),
    kind,
    format,
    scope,
    investigationId: cases ? id : null,
    evidenceId: evidence ? id : null,
    maxRecords: limited ? Number(limit) : 100,
    draft: null,
  };
  const invalidDate =
    scope.from !== null && scope.to !== null && scope.from > scope.to;
  const invalidLimit =
    limited &&
    (!Number.isInteger(request.maxRecords) ||
      request.maxRecords < 1 ||
      request.maxRecords > 1000);
  const disabled =
    !request.title ||
    ((cases || evidence) && !id) ||
    (evidence && !request.analyst) ||
    invalidDate ||
    invalidLimit;
  const jobs = useQuery({
    queryKey: ["report-jobs"],
    queryFn: api.reportJobs,
    staleTime: 0,
    refetchInterval: ({ state }) =>
      state.data?.some((j) => !j.finishedAt) ? 750 : false,
  });
  const preview = useMutation({ mutationFn: api.previewReport, gcTime: 0 });
  const save = useMutation({
    mutationFn: api.exportReport,
    onSuccess: (job) => {
      if (!job) return;
      client.setQueryData<ReportJob[]>(["report-jobs"], (old) =>
        [job, ...(old ?? []).filter((j) => j.id !== job.id)].slice(0, 100),
      );
      void client.invalidateQueries({ queryKey: ["report-jobs"] });
    },
  });
  const cancel = useMutation({
    mutationFn: api.cancelReport,
    onSuccess: () => jobs.refetch(),
  });
  const csv = useMutation({ mutationFn: api.exportEvents });
  const cancelCsv = useMutation({ mutationFn: api.cancelExport });
  const current = JSON.stringify(preview.variables) === JSON.stringify(request);
  function select(value: ReportKind) {
    if (title === reportKinds[kind]) setTitle(reportKinds[value]);
    if (!cases || !["timeline", "incident", "investigation"].includes(value))
      setId("");
    setKind(value);
  }
  return (
    <div className="page">
      <PageHeader
        title="Reports"
        actions={
          <div className="detection-actions">
            <Button
              disabled={disabled || preview.isPending}
              onClick={() => preview.mutate(request)}
            >
              <FileText size={15} />
              Preview report
            </Button>
            <Button
              variant="primary"
              disabled={disabled || save.isPending}
              onClick={() => save.mutate(request)}
            >
              <Download size={15} />
              Save report
            </Button>
          </div>
        }
        description="Prepare a local report with record references, applied filters and limitations."
      />
      <div className="report-grid">
        <div className="detection-form">
          <section className="panel detection-form detection-scan">
            <div className="report-fields">
              <label>
                Report type
                <select
                  value={kind}
                  onChange={(e) => select(e.target.value as ReportKind)}
                >
                  {Object.entries(reportKinds).map(([k, v]) => (
                    <option key={k} value={k}>
                      {v}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Format
                <select
                  value={format}
                  onChange={(e) => setFormat(e.target.value as ReportFormat)}
                >
                  {["json", "csv", "html", "pdf"].map((v) => (
                    <option key={v} value={v}>
                      {v.toUpperCase()}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            <label>
              Report title
              <input
                maxLength={255}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
              />
            </label>
            <label>
              Analyst{evidence ? " (required)" : ""}
              <input
                maxLength={256}
                value={analyst}
                onChange={(e) => setAnalyst(e.target.value)}
              />
            </label>
            {(cases || evidence) && (
              <RecordPicker
                key={evidence ? "evidence" : "cases"}
                evidence={evidence}
                value={id}
                onChange={setId}
              />
            )}
            {evidence && (
              <span className="muted small">
                Preview and export each record an access in the chain of
                custody.
              </span>
            )}
            {events && (
              <label>
                Event query
                <input
                  value={query}
                  onChange={(e) => setQuery(e.target.value)}
                  placeholder="All events · Explorer syntax"
                />
              </label>
            )}
            {filtered && (
              <div className="report-fields">
                <label>
                  {kind === "attack"
                    ? "Rule / alert severity"
                    : "Event severity"}
                  <select
                    value={severity}
                    onChange={(e) =>
                      setSeverity(e.target.value as Severity | "")
                    }
                  >
                    <option value="">All severities</option>
                    {severities.map((s) => (
                      <option key={s}>{s}</option>
                    ))}
                  </select>
                </label>
                <label>
                  Event source
                  <input
                    value={source}
                    onChange={(e) => setSource(e.target.value)}
                    placeholder="All sources"
                  />
                </label>
                <label>
                  From (local)
                  <input
                    type="datetime-local"
                    value={from}
                    onChange={(e) => setFrom(e.target.value)}
                  />
                </label>
                <label>
                  Through (local)
                  <input
                    type="datetime-local"
                    value={to}
                    onChange={(e) => setTo(e.target.value)}
                  />
                </label>
              </div>
            )}
            {limited && (
              <label>
                Record limit
                <input
                  type="number"
                  min={1}
                  max={1000}
                  value={limit}
                  onChange={(e) => setLimit(e.target.value)}
                />
              </label>
            )}
            {kind === "detection" && (
              <span className="muted small">
                Selects the latest matching event IDs first. The limit applies
                to both event and alert counts.
              </span>
            )}
            {invalidDate && (
              <span role="alert">Start time must precede the end time.</span>
            )}
            {invalidLimit && (
              <span role="alert">Choose between 1 and 1,000 records.</span>
            )}
            <Failure error={save.error ?? cancel.error} />
            {save.isSuccess && !save.data && (
              <span role="status">Save cancelled.</span>
            )}
            {kind === "overview" && (
              <details>
                <summary>Large event datasets</summary>
                <p className="muted small">
                  Stream matching events and fingerprints to CSV, up to one
                  million rows. This separate export ignores the report title
                  and record limit.
                </p>
                {csv.isPending ? (
                  <Button
                    onClick={() => cancelCsv.mutate()}
                    disabled={cancelCsv.isPending}
                  >
                    Cancel CSV export
                  </Button>
                ) : (
                  <Button
                    disabled={invalidDate}
                    onClick={() => csv.mutate(scope)}
                  >
                    Export matching events
                  </Button>
                )}
                <Failure error={csv.error ?? cancelCsv.error} />
                {csv.data && (
                  <p role="status">
                    {csv.data.cancelled
                      ? "CSV export cancelled"
                      : formatNumber(csv.data.exported) + " events exported"}
                  </p>
                )}
              </details>
            )}
          </section>
          {jobs.isError && (
            <ErrorState error={jobs.error} retry={() => void jobs.refetch()} />
          )}
          {jobs.data
            ?.filter((job, i) => !job.finishedAt || i < 3)
            .map((job) => (
              <section
                className="panel detection-scan detection-form"
                key={job.id}
              >
                <div className="detection-actions">
                  <strong>{job.name}</strong>
                  <span>{job.status}</span>
                  <span className="small muted">
                    {formatTime(job.startedAt)}
                  </span>
                </div>
                {!job.finishedAt && (
                  <div className="detection-actions">
                    <progress
                      aria-label="Report generation"
                      max={job.total || 1}
                      value={job.total ? job.processed : undefined}
                    />
                    <Button
                      size="sm"
                      disabled={cancel.isPending}
                      onClick={() => cancel.mutate(job.id)}
                    >
                      Cancel report
                    </Button>
                  </div>
                )}
                {job.error && (
                  <p className="inline-error" role="alert">
                    {job.error}
                  </p>
                )}
                {job.result && (
                  <span className="muted small" role="status">
                    {job.result}
                  </span>
                )}
              </section>
            ))}
        </div>
        <section
          className="panel detection-scan report-preview"
          aria-label="Report preview"
        >
          {current && preview.isPending ? (
            <LoadingState label="Preparing preview…" />
          ) : current && preview.isError ? (
            <ErrorState
              error={preview.error}
              retry={() => preview.mutate(request)}
            />
          ) : current && preview.data ? (
            <Preview document={preview.data} />
          ) : (
            <EmptyState
              title="Report preview"
              description="Choose a scope and preview up to 25 rows per section before saving a new file."
            />
          )}
        </section>
      </div>
    </div>
  );
}
