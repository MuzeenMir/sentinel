import { useState } from "react";
import { useQuery, useMutation } from "@tanstack/react-query";
import { ShieldCheck, CheckCircle2, RefreshCw } from "lucide-react";
import {
  copilotApi,
  type CopilotProposal,
  type PendingProposal,
} from "../services/copilot";
import {
  containmentApi,
  failureReason,
  untilText,
  type EnforcementAction,
} from "../services/containment";
import { PartialFreezeWarning } from "../components/PartialFreezeWarning";
import { ProposalCard } from "../components/ProposalCard";

const SEVERITY_STYLES: Record<string, string> = {
  critical: "text-red-400 bg-red-500/10 border-red-500/20",
  high: "text-amber-400 bg-amber-500/10 border-amber-500/20",
  medium: "text-cyan-300 bg-cyan-500/10 border-cyan-500/20",
  low: "text-slate-300 bg-slate-500/10 border-slate-500/20",
  info: "text-slate-400 bg-slate-500/10 border-slate-500/20",
};

/** The items of each kind together, in the order in which the kinds came. */
function byKind(items: PendingProposal[]): PendingProposal[][] {
  const kinds = new Map<string, PendingProposal[]>();
  for (const item of items) {
    const kind = item.kind ?? item.proposal.proposal_id;
    kinds.set(kind, [...(kinds.get(kind) ?? []), item]);
  }
  return [...kinds.values()];
}

/**
 * Approval queue: the reversible actions the auto-triage worker proposed from
 * detector alerts. A human confirms each one — nothing is executed by loading
 * this page or by opening a proposal. Advisory-only invariant preserved.
 */
export function Approvals() {
  const [confirmedIds, setConfirmedIds] = useState<
    Record<string, EnforcementAction>
  >({});

  const query = useQuery({
    queryKey: ["copilot", "proposals"],
    queryFn: () => copilotApi.listProposals().then((r) => r.data),
  });

  const confirm = useMutation({
    mutationFn: (proposal: CopilotProposal) =>
      containmentApi.approve(proposal).then((r) => r.data.enforcement_action),
    onSuccess: (action, proposal) => {
      setConfirmedIds((m) => ({
        ...m,
        [proposal.proposal_id]: action,
      }));
    },
  });

  const items = query.data?.proposals ?? [];

  const entry = (item: PendingProposal, explained: boolean) => (
    <div key={item.proposal.proposal_id} className="space-y-2">
      <div className="flex items-center gap-2">
        <span
          className={`rounded-full border px-2 py-0.5 text-[10px] font-medium uppercase tracking-wide ${
            SEVERITY_STYLES[item.severity] ?? SEVERITY_STYLES.info
          }`}
        >
          {item.severity}
        </span>
        <span className="font-mono text-xs text-slate-400">
          {item.comm ?? "process"} on {item.hostname ?? "node"}
        </span>
        <span className="ml-auto font-mono text-[10px] text-slate-600">
          node_alert:{item.alert_id}
        </span>
      </div>

      {item.command && (
        <p className="break-all rounded bg-slate-950/60 px-2 py-1 font-mono text-[13px] text-slate-300">
          {item.command}
        </p>
      )}

      {explained && item.triage_text && (
        <div className="card p-4">
          <p className="whitespace-pre-wrap text-sm text-slate-200">
            {item.triage_text}
          </p>
          {item.explained_for != null &&
            item.explained_for !== item.alert_id && (
              <p className="mt-2 text-xs text-slate-400">
                Written for alert {item.explained_for}, which was of the same
                kind.
              </p>
            )}
          {item.citations.length > 0 && (
            <div className="mt-2 flex flex-wrap gap-1">
              {item.citations.map((c) => (
                <span
                  key={c}
                  className="rounded bg-slate-800 px-2 py-0.5 text-[10px] font-mono text-cyan-300"
                >
                  {c}
                </span>
              ))}
            </div>
          )}
        </div>
      )}

      {!confirmedIds[item.proposal.proposal_id] && (
        <ProposalCard
          proposal={item.proposal}
          pending={confirm.isPending}
          onConfirm={(proposal) => confirm.mutate(proposal)}
        />
      )}
      {confirm.isError &&
        confirm.variables?.proposal_id === item.proposal.proposal_id && (
          <p role="alert" className="text-sm text-red-400">
            Nothing was changed: {failureReason(confirm.error)}
          </p>
        )}

      {confirmedIds[item.proposal.proposal_id] && (
        <>
          <p className="flex items-center gap-2 text-sm text-emerald-400">
            <CheckCircle2 className="h-4 w-4" />
            {`In force ${untilText(confirmedIds[item.proposal.proposal_id].expires_at)}.`}
          </p>
          <PartialFreezeWarning
            action={confirmedIds[item.proposal.proposal_id]}
          />
        </>
      )}
    </div>
  );

  return (
    <div className="mx-auto max-w-3xl space-y-4">
      <div className="flex items-center gap-3">
        <div>
          <h1 className="flex items-center gap-2 text-xl font-semibold text-white">
            <ShieldCheck className="h-5 w-5 text-cyan-400" />
            Pending Approvals
          </h1>
          <p className="mt-1 text-sm text-slate-400">
            Reversible actions the analyst proposed from detector alerts. Review
            the grounded triage, then confirm — nothing runs until you do.
          </p>
        </div>
        <button
          type="button"
          onClick={() => query.refetch()}
          disabled={query.isFetching}
          className="ml-auto flex items-center gap-2 rounded-lg bg-slate-800 px-3 py-1.5 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
        >
          <RefreshCw
            className={`h-3.5 w-3.5 ${query.isFetching ? "animate-spin" : ""}`}
          />
          Refresh
        </button>
      </div>

      {query.isError && (
        <p className="text-sm text-red-400">
          Could not load the approval queue.
        </p>
      )}

      {!query.isLoading && items.length === 0 && (
        <div className="card p-6 text-center text-sm text-slate-400">
          No pending proposals. New detector alerts are triaged automatically
          and will appear here for confirmation.
        </div>
      )}

      {items.length >= 200 && (
        <p className="text-sm text-amber-200">
          Showing the 200 most urgent, critical first. There may be more:
          approve or fix the source of these to see the rest.
        </p>
      )}

      <div className="space-y-4">
        {byKind(items).map(([latest, ...earlier]) => (
          <div key={latest.proposal.proposal_id} className="space-y-2">
            {entry(latest, true)}
            {earlier.length > 0 && (
              <details className="text-sm text-slate-400">
                <summary className="cursor-pointer text-slate-300">
                  {(latest.times ?? 1) - 1} earlier like this
                  {earlier.length < (latest.times ?? 1) - 1 &&
                    `, of which ${earlier.length} are listed`}
                </summary>
                <div className="mt-3 space-y-4 border-l border-slate-700 pl-4">
                  {earlier.map((item) => entry(item, false))}
                </div>
              </details>
            )}
          </div>
        ))}
      </div>

      <p className="text-[11px] text-slate-600">
        The copilot only proposes. Approving applies the action to this host
        under your name, and it is undone automatically when it expires.
      </p>
    </div>
  );
}
