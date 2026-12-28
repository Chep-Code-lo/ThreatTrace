import { QueryClient } from "@tanstack/react-query";

// Keep one landing page per route for quick back-navigation. Filtered
// results and subsequent pages can be discarded on the last unsubscribe.
export function pageGcTime(isDefaultPage: boolean) {
  return isDefaultPage ? 5_000 : 0;
}

export function createQueryClient() {
  const client = new QueryClient({
    defaultOptions: {
      queries: {
        retry: false,
        refetchOnWindowFocus: false,
        staleTime: 5_000,
        gcTime: 30_000,
      },
      mutations: { retry: false, gcTime: 0 },
    },
  });
  // Each cursor, scope and grant has its own key. Release those projections
  // when the last observer leaves, including discarded import previews.
  for (const key of [
    ["events"],
    ["dashboard"],
    ["preview"],
    ["import-errors"],
    ["detection", "rules"],
    ["detection", "versions"],
    ["detection", "alerts"],
    ["indicators", "list"],
    ["evidence", "list"],
    ["cases", "list"],
    ["cases", "activity"],
    ["report-picker"],
  ]) {
    client.setQueryDefaults(key, { gcTime: 0 });
  }
  return client;
}
