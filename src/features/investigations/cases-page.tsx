import { useState } from "react";
import { pageGcTime } from "../../app/query-client";
import { useSearchParams } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import type { ColumnDef } from "@tanstack/react-table";
import { Plus } from "lucide-react";
import { api } from "../../services/ipc";
import { DataTable } from "../../components/data-table";
import { PageHeader } from "../../components/page-header";
import { SeverityBadge } from "../../components/severity-badge";
import { Button } from "../../components/ui/button";
import { ErrorState, LoadingState, EmptyState } from "../../components/states";
import { formatNumber, formatTime } from "../../lib/utils";
import { severities, type Severity } from "../../types/contracts";
import {
  caseStatuses,
  artifactKinds,
  type CaseSummary,
  type CaseStatus,
} from "../../types/investigations";
import { Pager } from "../detection/controls";
import { CaseEditor } from "./case-editor";
import { CaseWorkspace } from "./case-workspace";
import "../detection/detection.css";
import "./cases.css";

const columns: ColumnDef<CaseSummary>[] = [
  {
    header: "Severity",
    size: 110,
    cell: ({ row }) => <SeverityBadge severity={row.original.severity} />,
  },
  { header: "Case", size: 300, accessorKey: "title" },
  {
    header: "Status",
    size: 155,
    cell: ({ row }) => row.original.status.replace("_", " "),
  },
  {
    header: "Assigned analyst",
    size: 180,
    cell: ({ row }) => row.original.assignedAnalyst || "Unassigned",
  },
  {
    header: "Updated",
    size: 180,
    cell: ({ row }) => formatTime(row.original.updatedAt),
  },
];

export default function CasesPage() {
  const [params, setParams] = useSearchParams();
  const [creating, setCreating] = useState(false);
  const [query, setQuery] = useState("");
  const [term, setTerm] = useState("");
  const [severity, setSeverity] = useState<Severity | null>(null);
  const [status, setStatus] = useState<CaseStatus | null>(null);
  const [pages, setPages] = useState<string[]>([]);
  const id = params.get("id");
  const kind = artifactKinds.find((k) => k === params.get("kind"));
  const item = params.get("item");
  const pending = kind && item ? { kind, id: item } : undefined;
  const request = {
    query,
    severity,
    status,
    cursor: pages.at(-1) ?? null,
    limit: 25,
  };
  const list = useQuery({
    queryKey: ["cases", "list", request],
    gcTime: pageGcTime(
      !query && !severity && !status && request.cursor === null,
    ),
    queryFn: () => api.investigations(request),
    enabled: !id,
  });
  function open(id: string) {
    setCreating(false);
    const next = new URLSearchParams(params);
    next.set("id", id);
    setParams(next);
  }
  const next = list.data?.nextCursor;
  if (id)
    return (
      <CaseWorkspace
        key={id}
        id={id}
        pending={pending}
        done={() => setParams({ id }, { replace: true })}
        back={() => setParams({})}
      />
    );
  return (
    <div className="page">
      <PageHeader
        title="Investigations"
        description="Organize local observations, assessments and analyst notes by case."
        actions={
          <Button variant="primary" onClick={() => setCreating(true)}>
            <Plus size={15} />
            New case
          </Button>
        }
      />
      {pending && (
        <div className="panel panel-heading">
          <span>
            Choose a case to link {pending.kind} #{pending.id}.
          </span>
          <Button size="sm" onClick={() => setParams({})}>
            Cancel linking
          </Button>
        </div>
      )}
      <form
        className="filter-bar"
        onSubmit={(e) => {
          e.preventDefault();
          setQuery(term.trim());
          setPages([]);
        }}
      >
        <input
          aria-label="Search cases"
          placeholder="Search title or description"
          maxLength={512}
          value={term}
          onChange={(e) => setTerm(e.target.value)}
        />
        <select
          aria-label="Case status filter"
          value={status ?? ""}
          onChange={(e) => {
            setStatus((e.target.value as CaseStatus) || null);
            setPages([]);
          }}
        >
          <option value="">All statuses</option>
          {caseStatuses.map((s) => (
            <option key={s} value={s}>
              {s.replace("_", " ")}
            </option>
          ))}
        </select>
        <select
          aria-label="Case severity filter"
          value={severity ?? ""}
          onChange={(e) => {
            setSeverity((e.target.value as Severity) || null);
            setPages([]);
          }}
        >
          <option value="">All severities</option>
          {severities.map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
        <Button type="submit">Search</Button>
      </form>
      <section className="panel">
        {list.isPending ? (
          <LoadingState />
        ) : list.isError ? (
          <ErrorState error={list.error} retry={() => void list.refetch()} />
        ) : (
          <>
            {list.data.total ? (
              <DataTable
                label="Investigations"
                columns={columns}
                data={list.data.items}
                onSelect={(c) => open(c.id)}
              />
            ) : (
              <EmptyState
                title="No matching cases"
                description="Create a case or adjust the search filters."
              />
            )}
            <div className="panel-heading">
              <span>{formatNumber(list.data.total)} matching cases</span>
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
      {creating && <CaseEditor close={() => setCreating(false)} saved={open} />}
    </div>
  );
}
