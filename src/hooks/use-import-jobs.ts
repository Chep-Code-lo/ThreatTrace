import { useEffect, useRef } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../services/ipc";
import { useImportStore } from "../stores/import-store";
import type { ImportJob } from "../types/contracts";
export function activeJob(job: ImportJob): boolean {
  return job.status === "pending" || job.status === "running";
}
export function useImportJobs() {
  const queued = useImportStore((state) => state.queue.length);
  const client = useQueryClient();
  const previous = useRef<string | null>(null);
  const pendingEvtx = useRef(new Set<string>());
  const result = useQuery({
    queryKey: ["imports"],
    queryFn: api.importJobs,
    staleTime: 0,
    refetchInterval: (query) =>
      queued > 0 || query.state.data?.some(activeJob) ? 750 : false,
  });
  useEffect(() => {
    if (!result.data) return;
    const signature = result.data
      .map((job) => `${job.id}:${job.imported}:${job.status}`)
      .join("|");
    if (previous.current !== null && previous.current !== signature) {
      void client.invalidateQueries({ queryKey: ["dashboard"] });
      void client.invalidateQueries({ queryKey: ["events"] });
      if (
        result.data.some(
          (job) => pendingEvtx.current.has(job.id) && job.finishedAt !== null,
        )
      ) {
        void client.invalidateQueries({ queryKey: ["event"] });
      }
      void client.invalidateQueries({ queryKey: ["detection"] });
      void client.invalidateQueries({ queryKey: ["indicators"] });
      void client.invalidateQueries({ queryKey: ["attack"] });
      void client.invalidateQueries({ queryKey: ["sources"] });
      void client.invalidateQueries({ queryKey: ["database"] });
    }
    pendingEvtx.current = new Set(
      result.data
        .filter((job) => job.format === "evtx" && activeJob(job))
        .map((job) => job.id),
    );
    previous.current = signature;
  }, [result.data, client]);
  return result;
}
