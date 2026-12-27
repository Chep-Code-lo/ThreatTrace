import { useQuery } from "@tanstack/react-query";
import { api } from "../services/ipc";
export function useSources() {
  return useQuery({
    queryKey: ["sources"],
    queryFn: api.sources,
    staleTime: 30_000,
  });
}
