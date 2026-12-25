import { useQuery } from "@tanstack/react-query";
import { api } from "./api";

export type OptionalService =
  "data-collector" | "compliance-engine" | "hardening-service" | "hids-agent";

export type ServiceState = "running" | "not_responding" | "not_installed";

/**
 * Which optional services this installation has. When that cannot be read,
 * nothing counts as missing: a page that shows its own error is better than one
 * that disappears.
 */
export function useOptionalServices() {
  const { data, isLoading } = useQuery({
    queryKey: ["node-services"],
    queryFn: () =>
      api
        .get<{
          services?: Partial<Record<OptionalService, ServiceState>>;
          version?: string | null;
        }>("/api/v1/node/services")
        .then((r) => r.data),
    staleTime: 60_000,
    refetchInterval: 60_000,
    retry: false,
  });
  return {
    isLoading,
    isMissing: (service: OptionalService) =>
      data?.services?.[service] === "not_installed",
    version: data?.version ?? undefined,
  };
}
