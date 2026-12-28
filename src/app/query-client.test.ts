import { QueryObserver } from "@tanstack/react-query";
import { expect, it, vi } from "vitest";
import { createQueryClient, pageGcTime } from "./query-client";

it("preserves the default page for five seconds without delaying invalidation", async () => {
  vi.useFakeTimers();
  const client = createQueryClient();
  const queryFn = vi.fn(async () => ({ items: [1] }));
  const landing = {
    queryKey: ["events", { query: "", cursor: null }],
    queryFn,
    gcTime: pageGcTime(true),
  };
  const filtered = {
    ...landing,
    queryKey: ["events", { query: "scope", cursor: null }],
    gcTime: pageGcTime(false),
  };
  try {
    await client.fetchQuery(landing);
    await client.fetchQuery(filtered);
    await vi.advanceTimersByTimeAsync(4_999);
    expect(client.getQueryData(filtered.queryKey)).toBeUndefined();
    await client.fetchQuery(landing);
    expect(queryFn).toHaveBeenCalledTimes(2);
    await client.invalidateQueries({ queryKey: ["events"] });
    await client.fetchQuery(landing);
    expect(queryFn).toHaveBeenCalledTimes(3);
    await vi.advanceTimersByTimeAsync(5_000);
    expect(client.getQueryData(landing.queryKey)).toBeUndefined();
  } finally {
    client.clear();
    vi.useRealTimers();
  }
});

it("releases abandoned cursors and file previews while preserving observed data", async () => {
  vi.useFakeTimers();
  const client = createQueryClient();
  try {
    client.setQueryData(["sources"], []);
    const key = ["events", { cursor: 1 }];
    client.setQueryData(key, { items: [1] });
    const observer = new QueryObserver(client, {
      queryKey: key,
      enabled: false,
    });
    const unsubscribe = observer.subscribe(() => undefined);
    for (let i = 2; i < 102; i++) {
      client.setQueryData(["events", { cursor: i }], { items: [i] });
      client.setQueryData(["preview", i], { records: [i] });
    }
    await vi.advanceTimersByTimeAsync(1);
    expect(client.getQueryCache().getAll()).toHaveLength(2);
    expect(client.getQueryData(key)).toEqual({ items: [1] });
    unsubscribe();
    await vi.advanceTimersByTimeAsync(1);
    expect(client.getQueryData(key)).toBeUndefined();
    expect(client.getQueryData(["sources"])).toEqual([]);
    await vi.advanceTimersByTimeAsync(30_000);
    expect(client.getQueryCache().getAll()).toHaveLength(0);
  } finally {
    client.clear();
    vi.useRealTimers();
  }
});
