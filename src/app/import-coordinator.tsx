import { useEffect } from "react";
import { listen, type UnlistenFn } from "@tauri-apps/api/event";
import { useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";
import { api, desktopAvailable, errorMessage } from "../services/ipc";
import { useImportStore } from "../stores/import-store";
import { activeJob, useImportMonitor } from "../hooks/use-import-jobs";
import type { FileSelection, ImportJob } from "../types/contracts";
/** Global bounded queue continues across navigation; only reviewed files enter it. */
export function ImportCoordinator() {
  const jobs = useImportMonitor();
  const client = useQueryClient();
  const navigate = useNavigate();
  const queue = useImportStore((state) => state.queue);
  const starting = useImportStore((state) => state.starting);
  const queueError = useImportStore((state) => state.queueError);
  useEffect(() => {
    if (!desktopAvailable()) return;
    let disposed = false;
    const listeners: UnlistenFn[] = [];
    const register = (promise: Promise<UnlistenFn>) => {
      void promise
        .then((fn) => {
          if (disposed) fn();
          else listeners.push(fn);
        })
        .catch((error) =>
          useImportStore.getState().setQueueError(errorMessage(error)),
        );
    };
    register(
      listen<FileSelection[]>("import-files-selected", (event) => {
        useImportStore.getState().addFiles(event.payload);
        navigate("/imports");
      }),
    );
    register(
      listen<{ code: string; message: string }>(
        "import-files-error",
        (event) => {
          useImportStore.getState().setQueueError(errorMessage(event.payload));
          navigate("/imports");
        },
      ),
    );
    return () => {
      disposed = true;
      listeners.forEach((fn) => fn());
    };
  }, [navigate]);
  useEffect(() => {
    const next = queue[0];
    if (
      !next ||
      starting ||
      queueError ||
      !jobs.data ||
      jobs.data.filter(activeJob).length >= 2
    )
      return;
    const store = useImportStore.getState();
    // Zustand may publish the next queue item before the query observer's
    // batched notification. Consult the synchronous cache in that gap.
    const latest = client.getQueryData<ImportJob[]>(["imports"]);
    if (store.starting || !latest || latest.filter(activeJob).length >= 2)
      return;
    store.setStarting(true);
    void api
      .startImport(next.file.id, next.options)
      .then(async (job) => {
        // A history request started before enqueue must not erase the active
        // job and stop polling before its first progress update.
        await client.cancelQueries({ queryKey: ["imports"] });
        client.setQueryData<ImportJob[]>(["imports"], (previous) =>
          [job, ...(previous ?? []).filter((item) => item.id !== job.id)].slice(
            0,
            100,
          ),
        );
        useImportStore.getState().removeQueuedFile(next.file.id);
      })
      .catch((error) =>
        useImportStore.getState().setQueueError(errorMessage(error)),
      )
      .finally(() => useImportStore.getState().setStarting(false));
  }, [queue, starting, queueError, jobs.data, client]);
  return null;
}
