import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api } from "../../services/ipc";
import { Pager } from "../detection/controls";
import { ErrorState, LoadingState } from "../../components/states";

export function RecordPicker({
  evidence,
  value,
  onChange,
}: {
  evidence: boolean;
  value: string;
  onChange: (id: string) => void;
}) {
  const [pages, setPages] = useState<(string | null)[]>([null]);
  const cursor = pages.at(-1) ?? null;
  const data = useQuery({
    queryKey: ["report-picker", evidence, cursor],
    queryFn: async () => {
      const request = { query: "", cursor, limit: 25 };
      const result = evidence
        ? await api.evidence(request)
        : await api.investigations({
            ...request,
            status: null,
            severity: null,
          });
      return {
        items: result.items.map((item) => ({
          id: item.id,
          title:
            "originalFilename" in item ? item.originalFilename : item.title,
        })),
        next: result.nextCursor,
      };
    },
    staleTime: 0,
  });
  if (data.isError)
    return <ErrorState error={data.error} retry={() => void data.refetch()} />;
  if (!data.data) return <LoadingState />;
  const { items, next } = data.data;
  const label = evidence ? "Evidence record" : "Investigation";
  function move(nextPages: (string | null)[]) {
    setPages(nextPages);
    onChange("");
  }
  return (
    <div className="detection-actions">
      <label className="report-picker">
        {label}
        <select value={value} onChange={(e) => onChange(e.target.value)}>
          <option value="">
            {items.length
              ? "Choose a record"
              : evidence
                ? "No evidence acquired"
                : "No investigations created"}
          </option>
          {items.map((item) => (
            <option key={item.id} value={item.id}>
              {item.title} · {item.id.slice(0, 8)}
            </option>
          ))}
        </select>
      </label>
      {(pages.length > 1 || next) && (
        <Pager
          back={pages.length > 1 ? () => move(pages.slice(0, -1)) : undefined}
          next={next ? () => move([...pages, next]) : undefined}
        />
      )}
    </div>
  );
}
