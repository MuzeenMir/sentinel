import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { isAxiosError } from "axios";
import { chainsApi, type ChainSummary } from "../services/chains";
import { tacticLabel } from "../components/chains/model";

const BADGE: Record<string, string> = {
  critical: "badge-critical",
  high: "badge-high",
  medium: "badge-medium",
};

export function Chains() {
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["chains"],
    queryFn: () => chainsApi.list().then((r) => r.data.chains),
    refetchInterval: 15_000,
  });

  const forbidden = isAxiosError(error) && error.response?.status === 403;

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Attack chains</h1>
        <p className="mt-1 max-w-2xl text-sm text-slate-400">
          Commands linked by what started them. A chain can surface an intrusion
          even when no single command raised an alert.
        </p>
      </div>

      {isLoading && <p className="text-sm text-slate-400">Loading chains…</p>}
      {isError && (
        <p role="alert" className="text-sm text-red-400">
          {forbidden
            ? "Your role cannot view attack chains, because they show other users' commands."
            : "Attack chains could not be loaded. Check that the API gateway can reach the database."}
        </p>
      )}
      {data?.length === 0 && (
        <div className="card p-8 text-center">
          <p className="font-medium text-slate-200">No attack chains</p>
          <p className="mt-1 text-sm text-slate-400">
            Host activity is being correlated. A chain appears here as soon as
            one opens.
          </p>
        </div>
      )}
      {!!data?.length && (
        <ul className="card divide-y divide-slate-700/50">
          {data.map((chain) => (
            <ChainRow key={chain.chain_id} chain={chain} />
          ))}
        </ul>
      )}
    </div>
  );
}

function ChainRow({ chain }: { chain: ChainSummary }) {
  return (
    <li>
      <Link
        to={`/chains/${chain.chain_id}`}
        className="block px-5 py-4 hover:bg-slate-800/60 focus:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-cyan-400"
      >
        <div className="flex flex-wrap items-center gap-3">
          <span className={BADGE[chain.severity] ?? "badge-info"}>
            {chain.severity}
          </span>
          <span className="font-medium text-slate-100">{chain.title}</span>
          <span className="ml-auto text-xs text-slate-400">
            {new Date(chain.last_seen).toLocaleString()}
          </span>
        </div>
        <p className="mt-1.5 text-sm text-slate-400">
          <span className="font-mono text-[13px]">{chain.hostname}</span>
          {`, ${chain.step_count} steps. `}
          {chain.origin === "emergent" && !chain.first_alert_at && (
            <span className="text-cyan-300">No single command alerted.</span>
          )}
        </p>
        <p className="sr-only">{chain.tactics.map(tacticLabel).join(", ")}</p>
      </Link>
    </li>
  );
}
