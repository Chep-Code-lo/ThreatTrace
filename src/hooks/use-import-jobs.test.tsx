import { QueryClientProvider } from "@tanstack/react-query";
import { act, render, screen } from "@testing-library/react";
import { expect, it, vi } from "vitest";
import { createQueryClient } from "../app/query-client";
import { useImportJobs, useImportMonitor } from "./use-import-jobs";
import type { ImportJob } from "../types/contracts";

const importJobs = vi.hoisted(() => vi.fn());
vi.mock("../services/ipc", () => ({ api: { importJobs } }));

function Coordinator() {
  useImportMonitor();
  return null;
}
function History() {
  const jobs = useImportJobs();
  return <span>{jobs.data?.[0]?.status}</span>;
}

it("polls once across observers, limits intermediate refreshes and flushes partial EVTX results immediately", async () => {
  vi.useFakeTimers();
  const client = createQueryClient();
  const invalidations = vi.spyOn(client, "invalidateQueries");
  let records = 0;
  let cancelled = false;
  importJobs.mockImplementation(async (): Promise<ImportJob[]> => [
    {
      id: "test",
      name: "synthetic.evtx",
      format: "evtx",
      processed: ++records,
      imported: records,
      failed: 0,
      duplicates: 0,
      bytesRead: records,
      totalBytes: 100,
      startedAt: 1,
      finishedAt: cancelled ? 20 : null,
      status: cancelled ? "cancelled" : "running",
      error: null,
      sourceSha256: null,
      sourceModifiedAt: null,
    },
  ]);
  const tick = async (ms: number) => {
    await act(async () => {
      await vi.advanceTimersByTimeAsync(ms);
    });
  };
  const view = render(
    <QueryClientProvider client={client}>
      <Coordinator />
      <History />
    </QueryClientProvider>,
  );
  try {
    await tick(10);
    expect(screen.getByText("running")).toBeVisible();
    expect(importJobs).toHaveBeenCalledTimes(1);
    for (let i = 0; i < 5; i++) await tick(760);
    expect(importJobs).toHaveBeenCalledTimes(6);
    const count = (key: string) =>
      invalidations.mock.calls.filter(
        ([filters]) => filters?.queryKey?.[0] === key,
      ).length;
    expect(count("events")).toBe(1);
    expect(count("database")).toBe(1);
    expect(count("event")).toBe(0);
    cancelled = true;
    await tick(760);
    expect(screen.getByText("cancelled")).toBeVisible();
    expect(count("events")).toBe(2);
    expect(count("database")).toBe(2);
    expect(count("event")).toBe(1);
    await tick(5_000);
    expect(importJobs).toHaveBeenCalledTimes(7);
  } finally {
    view.unmount();
    client.clear();
    vi.useRealTimers();
  }
});
