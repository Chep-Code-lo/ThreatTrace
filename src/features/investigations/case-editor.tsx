import { useState } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { Dialog } from "../../components/ui/dialog";
import { Button } from "../../components/ui/button";
import { api } from "../../services/ipc";
import {
  caseStatuses,
  type CaseInput,
  type CaseStatus,
  type Investigation,
} from "../../types/investigations";
import { severities, type Severity } from "../../types/contracts";
import { Failure } from "../detection/controls";

export function CaseEditor({
  item,
  close,
  saved,
}: {
  item?: Investigation;
  close: () => void;
  saved: (id: string) => void;
}) {
  const client = useQueryClient();
  const [form, setForm] = useState<CaseInput>({
    title: item?.title ?? "",
    severity: item?.severity ?? "info",
    status: item?.status ?? "new",
    description: item?.description ?? "",
    assignedAnalyst: item?.assignedAnalyst ?? "",
    tags: item?.tags ?? [],
    findings: item?.findings ?? "",
    conclusion: item?.conclusion ?? "",
    recommendations: item?.recommendations ?? "",
  });
  const [tags, setTags] = useState(form.tags.join("\n"));
  const update = (changes: Partial<CaseInput>) =>
    setForm({ ...form, ...changes });
  const save = useMutation({
    mutationFn: () =>
      api.saveInvestigation(item?.id ?? null, {
        ...form,
        title: form.title.trim(),
        tags:
          tags === form.tags.join("\n")
            ? form.tags
            : tags
                .split("\n")
                .map((t) => t.trim())
                .filter(Boolean),
      }),
    onSuccess: async (row) => {
      await client.invalidateQueries({ queryKey: ["cases"] });
      void client.invalidateQueries({ queryKey: ["detection"] });
      saved(row.id);
    },
  });
  return (
    <Dialog
      open
      side
      title={item ? "Edit case" : "New investigation"}
      description="Case records and notes stay in the local workspace."
      onOpenChange={(open) => {
        if (!open && !save.isPending) close();
      }}
    >
      <form
        className="detection-form"
        onSubmit={(e) => {
          e.preventDefault();
          if (!save.isPending) save.mutate();
        }}
      >
        <label>
          Case title
          <input
            required
            maxLength={256}
            value={form.title}
            onChange={(e) => update({ title: e.target.value })}
          />
        </label>
        <label>
          Assigned analyst
          <input
            maxLength={256}
            value={form.assignedAnalyst}
            onChange={(e) => update({ assignedAnalyst: e.target.value })}
          />
        </label>
        <label>
          Status
          <select
            value={form.status}
            onChange={(e) => update({ status: e.target.value as CaseStatus })}
          >
            {caseStatuses.map((s) => (
              <option key={s} value={s}>
                {s.replace("_", " ")}
              </option>
            ))}
          </select>
        </label>
        <label>
          Severity
          <select
            value={form.severity}
            onChange={(e) => update({ severity: e.target.value as Severity })}
          >
            {severities.map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </label>
        <label>
          Tags · one per line
          <textarea
            maxLength={4128}
            value={tags}
            onChange={(e) => setTags(e.target.value)}
          />
        </label>
        {(
          ["description", "findings", "conclusion", "recommendations"] as const
        ).map((k) => (
          <label key={k}>
            {k.charAt(0).toUpperCase() + k.slice(1)}
            <textarea
              maxLength={k === "findings" ? 65536 : 32768}
              value={form[k]}
              onChange={(e) => update({ [k]: e.target.value })}
            />
          </label>
        ))}
        <Failure error={save.error} />
        <Button
          variant="primary"
          type="submit"
          disabled={!form.title.trim() || save.isPending}
        >
          {save.isPending ? "Saving…" : item ? "Save case" : "Create case"}
        </Button>
      </form>
    </Dialog>
  );
}
