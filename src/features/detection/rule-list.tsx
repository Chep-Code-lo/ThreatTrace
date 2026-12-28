import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import type { ColumnDef } from "@tanstack/react-table";
import { DataTable } from "../../components/data-table";
import { SeverityBadge } from "../../components/severity-badge";
import { Button } from "../../components/ui/button";
import { Dialog } from "../../components/ui/dialog";
import { ErrorState, LoadingState } from "../../components/states";
import { api } from "../../services/ipc";
import { formatTime } from "../../lib/utils";
import type { RuleDefinition, RuleRecord } from "../../types/detection";
import { Failure, Pager } from "./controls";

const columns: ColumnDef<RuleRecord>[] = [
  { header: "Rule", accessorKey: "name", size: 280 },
  {
    header: "Severity",
    size: 115,
    cell: ({ row }) => <SeverityBadge severity={row.original.severity} />,
  },
  {
    header: "State",
    size: 110,
    cell: ({ row }) => (row.original.enabled ? "Enabled" : "Disabled"),
  },
  { header: "Version", accessorKey: "version", size: 90 },
  { header: "Checks", accessorKey: "executions", size: 100 },
  { header: "Matches", accessorKey: "matches", size: 100 },
  {
    header: "Updated",
    size: 175,
    cell: ({ row }) => formatTime(row.original.updatedAt),
  },
];
export function RuleList() {
  const [pages, setPages] = useState<string[]>([]);
  const [selected, setSelected] = useState<RuleRecord | "new" | null>(null);
  const cursor = pages.at(-1) ?? null;
  const rules = useQuery({
    queryKey: ["detection", "rules", cursor],
    queryFn: () => api.rules(cursor),
  });
  const next = rules.data?.nextCursor;
  return (
    <>
      <div className="panel-heading">
        <span className="muted">
          Checks and matches count evaluations across all versions, including
          rescans.
        </span>
        <Button onClick={() => setSelected("new")}>New rule</Button>
      </div>
      {rules.isPending ? (
        <LoadingState />
      ) : rules.isError ? (
        <ErrorState error={rules.error} retry={() => void rules.refetch()} />
      ) : (
        <>
          <DataTable
            data={rules.data.items}
            columns={columns}
            label="Detection rules"
            onSelect={setSelected}
          />
          <div className="panel-heading">
            <span>Page {pages.length + 1}</span>
            <Pager
              back={
                pages.length ? () => setPages(pages.slice(0, -1)) : undefined
              }
              next={next ? () => setPages([...pages, next]) : undefined}
            />
          </div>
        </>
      )}
      {selected && (
        <RuleDrawer
          record={selected === "new" ? null : selected}
          close={() => setSelected(null)}
        />
      )}
    </>
  );
}
function definition(record: RuleRecord): RuleDefinition {
  const {
    id,
    name,
    description,
    enabled,
    severity,
    confidence,
    logSource,
    condition,
    aggregation,
    tags,
    attack,
    references,
    version,
  } = record;
  return {
    id,
    name,
    description,
    enabled,
    severity,
    confidence,
    logSource,
    condition,
    aggregation,
    tags,
    attack,
    references,
    version: version + 1,
  };
}
function RuleDrawer({
  record,
  close,
}: {
  record: RuleRecord | null;
  close: () => void;
}) {
  const client = useQueryClient();
  const [pages, setPages] = useState<number[]>([]);
  const [editing, setEditing] = useState(!record);
  const [text, setText] = useState(() =>
    record ? JSON.stringify(definition(record), null, 2) : "",
  );
  const cursor = pages.at(-1) ?? null;
  const history = useQuery({
    queryKey: ["detection", "versions", record?.id, cursor],
    queryFn: () => api.ruleVersions(record?.id ?? "", cursor),
    enabled: !!record,
  });
  const next = history.data?.nextCursor;
  const save = useMutation({
    mutationFn: (text: string) => {
      let rule: RuleDefinition;
      try {
        rule = JSON.parse(text) as RuleDefinition;
      } catch {
        throw new Error("Enter a valid rule JSON document.");
      }
      if (
        record &&
        (rule?.id !== record.id || rule?.version !== record.version + 1)
      )
        throw new Error("Keep the rule ID and next version unchanged.");
      if (!record && rule?.version !== 1)
        throw new Error("New rules start at version 1.");
      return api.saveRule(JSON.stringify(rule));
    },
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: ["detection"] });
      close();
    },
  });
  return (
    <Dialog
      open
      side
      onOpenChange={(open) => {
        if (!open) close();
      }}
      title={record?.name ?? "New rule"}
      description={
        record
          ? record.id + " · version " + record.version
          : "Create a local declarative rule from JSON."
      }
    >
      <div className="detection-form">
        {record && (
          <>
            <p>{record.description}</p>
            <div className="detection-actions">
              <SeverityBadge severity={record.severity} />
              <span>
                Confidence {record.confidence}% ·{" "}
                {record.enabled ? "Enabled" : "Disabled"}
              </span>
            </div>
            <pre className="raw-view">
              {JSON.stringify(record.condition, null, 2)}
            </pre>
            {record.aggregation && (
              <p>
                At least {record.aggregation.threshold} matches per{" "}
                {record.aggregation.groupBy} in{" "}
                {record.aggregation.windowMs / 1000} seconds.
              </p>
            )}
            <div className="detection-actions">
              <Button
                disabled={save.isPending || editing}
                onClick={() =>
                  save.mutate(
                    JSON.stringify({
                      ...definition(record),
                      enabled: !record.enabled,
                    }),
                  )
                }
              >
                {record.enabled ? "Disable rule" : "Enable rule"}
              </Button>
              <Button onClick={() => setEditing(!editing)}>
                {editing ? "Close editor" : "Edit next version"}
              </Button>
            </div>
            <p className="muted small">
              Changes create a new version. A rescan may generate a new alert
              for a different version.
            </p>
          </>
        )}
        {editing && (
          <>
            <label>
              Rule JSON
              <textarea
                className="rule-editor"
                rows={16}
                value={text}
                maxLength={65536}
                onChange={(e) => setText(e.target.value)}
                spellCheck={false}
              />
            </label>
            <p className="muted small">
              Use the schema shown in version history. Each definition is
              limited to 32 KiB. Conditions support field comparisons, Boolean
              groups and local IOC verdicts.
            </p>
            <Button
              variant="primary"
              disabled={save.isPending || !text.trim()}
              onClick={() => save.mutate(text)}
            >
              Save version {record ? record.version + 1 : 1}
            </Button>
          </>
        )}
        <Failure error={save.error} />
        {record && (
          <>
            <h3>Version history</h3>
            {history.isPending ? (
              <LoadingState />
            ) : history.isError ? (
              <ErrorState
                error={history.error}
                retry={() => void history.refetch()}
              />
            ) : (
              history.data.items.map((v) => (
                <details key={v.definition.version}>
                  <summary>
                    Version {v.definition.version} ·{" "}
                    {v.definition.enabled ? "Enabled" : "Disabled"} ·{" "}
                    {formatTime(v.createdAt)}
                  </summary>
                  <pre className="raw-view">
                    {JSON.stringify(v.definition, null, 2)}
                  </pre>
                </details>
              ))
            )}
            {(pages.length > 0 || next) && (
              <Pager
                back={
                  pages.length ? () => setPages(pages.slice(0, -1)) : undefined
                }
                next={next ? () => setPages([...pages, next]) : undefined}
              />
            )}
          </>
        )}
      </div>
    </Dialog>
  );
}
