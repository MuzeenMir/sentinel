import { useQuery } from "@tanstack/react-query";
import {
  containmentApi,
  failureReason,
  type Intended,
  type Reach,
} from "../services/containment";

const SSH = 22;

const plural = (count: number, one: string, many: string) =>
  `${count} ${count === 1 ? one : many}`;

const listed = (items: string[]) =>
  items.length < 2
    ? items.join("")
    : `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;

function ProcessReach({ reach }: { reach: Reach }) {
  const count = reach.process_count ?? 0;
  const programs = (reach.programs ?? []).map((p) =>
    p.count > 1 ? `${p.name} (${p.count})` : p.name,
  );
  const ports = (reach.ports ?? []).map((p) => `${p.port} (${p.protocol})`);
  return (
    <>
      <p>
        Pauses {plural(count, "process", "processes")}: {listed(programs)}.
      </p>
      {ports.length > 0 && (
        <p className="text-amber-300">
          Nothing will answer on port {listed(ports)} meanwhile.
        </p>
      )}
      {reach.ports_unclear && (
        <p>
          {ports.length > 0
            ? "They may serve more ports."
            : "They may serve a port."}{" "}
          That cannot be seen from here.
        </p>
      )}
      {ports.length === 0 && !reach.ports_unclear && (
        <p>None of them serves a port.</p>
      )}
    </>
  );
}

function AddressReach({ reach }: { reach: Reach }) {
  const connections = reach.connections ?? [];
  if (connections.length === 0)
    return <p>No connection with it is open right now.</p>;
  return (
    <>
      <p>
        Cuts{" "}
        {plural(
          reach.connection_count ?? 0,
          "open connection",
          "open connections",
        )}
        :{" "}
        {listed(
          connections.map(
            (c) =>
              `${c.count} ${c.incoming ? "incoming on" : "outgoing to"} port ${c.port}`,
          ),
        )}
        .
      </p>
      {connections.some((c) => c.incoming && c.port === SSH) && (
        <p className="text-amber-300">
          Someone is connected over SSH from there. Make sure it is not you.
        </p>
      )}
    </>
  );
}

/**
 * What the action would hit, asked from the host when the dialog opens. Not
 * knowing is said as such, never shown as "nothing". It does not stand in the
 * way of approving: in an emergency the host may be slow to answer.
 */
export function ActionReach({ intended }: { intended: Intended }) {
  const reach = useQuery({
    queryKey: ["containment", "preview", intended],
    queryFn: () => containmentApi.preview(intended).then((r) => r.data),
    gcTime: 0,
    staleTime: Infinity,
    retry: false,
    refetchOnWindowFocus: false,
  });
  return (
    <section
      aria-label="What this affects"
      aria-live="polite"
      className="space-y-1 rounded-lg border border-slate-700 p-3 text-sm"
    >
      <h3 className="text-xs font-semibold text-slate-200">Right now</h3>
      {reach.isPending && <p>Checking what this would affect…</p>}
      {reach.isError && (
        <p className="text-amber-300">
          What this would affect is not known. {failureReason(reach.error)}
        </p>
      )}
      {reach.data?.refused != null && (
        <p className="text-amber-300">
          The host will refuse this: {reach.data.refused}.
        </p>
      )}
      {reach.data?.kind === "process" && <ProcessReach reach={reach.data} />}
      {reach.data?.kind === "address" && <AddressReach reach={reach.data} />}
      {reach.data?.incomplete && (
        <p className="text-amber-300">
          The host was slow to answer, so there may be more.
        </p>
      )}
    </section>
  );
}
