import { useEffect, useRef } from "react";
import { queryOptions, useQuery, useQueryClient } from "@tanstack/react-query";
import { api } from "../services/ipc";
import { useImportStore } from "../stores/import-store";
import type { ImportJob } from "../types/contracts";
export function activeJob(job: ImportJob): boolean {
  return job.status === "pending" || job.status === "running";
}
const history = queryOptions({
  queryKey: ["imports"],
  queryFn: api.importJobs,
  staleTime: 0,
});

// The persistent coordinator owns polling. An open history page subscribes
// to the same data without running a second timer or invalidation effect.
export function useImportJobs() {
  return useQuery({ ...history, refetchOnMount: false });
}

export function useImportMonitor() {
  const queued = useImportStore(
    (state) => state.queue.length > 0 && !state.queueError,
  );
  const client = useQueryClient();
  const previous = useRef<ImportJob[] | undefined>(undefined);
  const lastRefresh = useRef(Number.NEGATIVE_INFINITY);
  const result = useQuery({
    ...history,
    refetchIntervalInBackground: queued,
    refetchInterval: (query) =>
      queued || query.state.data?.some(activeJob) ? 750 : false,
  });
  useEffect(() => {
    if (!result.data) return;
    const prior = previous.current;
    previous.current = result.data;
    if (!prior) return;
    const byId = new Map(prior.map((job) => [job.id, job]));
    const ended = result.data.filter(
      (job) => !activeJob(job) && byId.get(job.id)?.status !== job.status,
    );
    const progressed = result.data.some(
      (job) => job.imported > (byId.get(job.id)?.imported ?? 0),
    );
    // Keep progress responsive without rerunning seven families of queries
    // for every batch. A terminal status always flushes partial results.
    const now = performance.now();
    if (!ended.length && (!progressed || now - lastRefresh.current < 5000))
      return;
    lastRefresh.current = now;
    for (const family of [
      "dashboard",
      "events",
      "detection",
      "indicators",
      "attack",
      "sources",
      "database",
    ]) {
      void client.invalidateQueries(
        { queryKey: [family] },
        { cancelRefetch: ended.length > 0 },
      );
    }
    if (ended.some((job) => job.format === "evtx")) {
      void client.invalidateQueries({ queryKey: ["event"] });
    }
  }, [result.data, client]);
  return result;
}
