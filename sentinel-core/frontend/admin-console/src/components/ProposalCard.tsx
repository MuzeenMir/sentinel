import { useState } from "react";
import { ShieldAlert, Lock } from "lucide-react";
import type { CopilotProposal } from "../services/copilot";
import { proposalTitle } from "./proposalTitle";
import { ActionReach } from "./ActionReach";
import { ConfirmDialog } from "./ConfirmDialog";

const minutes = (seconds: number) => Math.round(seconds / 60);

interface ProposalCardProps {
  proposal: CopilotProposal;
  pending?: boolean;
  onConfirm: (proposal: CopilotProposal) => void;
}

/**
 * Renders a copilot proposal. The proposal is NOT executed by rendering or by
 * opening the dialog — `onConfirm` only fires after the human confirms inside
 * the dialog. This preserves the advisory-only / no-auto-exec invariant.
 */
export function ProposalCard({
  proposal,
  pending,
  onConfirm,
}: ProposalCardProps) {
  const [dialogOpen, setDialogOpen] = useState(false);

  return (
    <div
      data-testid="proposal-card"
      className="card space-y-3 border-amber-500/20 p-4"
    >
      <div className="flex items-center gap-2">
        <ShieldAlert className="h-4 w-4 text-amber-400" />
        <span className="text-sm font-semibold text-white">
          {proposalTitle(proposal)}
        </span>
        <span className="ml-auto rounded-full bg-slate-800 px-2 py-0.5 text-[10px] font-medium uppercase tracking-wide text-amber-300">
          Proposed — not executed
        </span>
      </div>

      {proposal.rationale && (
        <p className="text-xs text-slate-400">{proposal.rationale}</p>
      )}

      <div className="flex items-center gap-3 text-[11px] text-slate-500">
        <span>Undone after {minutes(proposal.ttl_seconds)} minutes</span>
        {proposal.signature && (
          <span className="flex items-center gap-1 text-emerald-400">
            <Lock className="h-3 w-3" /> Signed
          </span>
        )}
      </div>

      <button
        type="button"
        onClick={() => setDialogOpen(true)}
        className="rounded-lg bg-amber-600/90 px-3 py-1.5 text-xs font-medium text-white hover:bg-amber-500"
      >
        Review and approve
      </button>

      <ConfirmDialog
        open={dialogOpen}
        title={proposalTitle(proposal)}
        confirmLabel="Approve and apply"
        pending={pending}
        onCancel={() => setDialogOpen(false)}
        onConfirm={() => {
          onConfirm(proposal);
          setDialogOpen(false);
        }}
      >
        <p>
          This takes effect on the host immediately and is undone automatically
          after {minutes(proposal.ttl_seconds)} minutes. It is recorded under
          your name.
        </p>
        <ActionReach intended={{ proposal }} />
        {proposal.rationale && (
          <p className="rounded-lg bg-slate-800/60 p-3 text-xs text-slate-400">
            {proposal.rationale}
          </p>
        )}
      </ConfirmDialog>
    </div>
  );
}
