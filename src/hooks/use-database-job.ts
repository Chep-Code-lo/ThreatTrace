import { useEffect, useRef } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, desktopAvailable } from "../services/ipc";
import type { DatabaseJob } from "../types/contracts";

export const databaseJobKey = ["database-job"] as const;
export function isDatabaseBusy(job: DatabaseJob | null | undefined) {
  return job?.status === "pending" || job?.status === "running";
}

export function useDatabaseJob(monitor = false) {
  return useQuery({
    queryKey: databaseJobKey,
    queryFn: api.databaseJob,
    enabled: desktopAvailable(),
    refetchInterval: (query) =>
      monitor && isDatabaseBusy(query.state.data) ? 500 : false,
    refetchIntervalInBackground: true,
  });
}

// Keep observing across route changes. A restored ID may now refer to a different
// record, so discard even inactive detail queries before the next navigation.
export function useDatabaseJobMonitor() {
  const client = useQueryClient();
  const { data: job } = useDatabaseJob(true);
  const handled = useRef<string | null>(null);
  useEffect(() => {
    if (!job || isDatabaseBusy(job) || handled.current === job.id) return;
    handled.current = job.id;
    if (
      (job.kind === "restore" || job.kind === "workspace_restore") &&
      job.status === "completed"
    ) {
      void client.resetQueries({
        predicate: (q) => q.queryKey[0] !== databaseJobKey[0],
      });
    } else {
      void client.invalidateQueries({ queryKey: ["database"] });
    }
  }, [client, job]);
}
