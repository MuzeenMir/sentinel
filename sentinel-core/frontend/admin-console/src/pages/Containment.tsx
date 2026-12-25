import { useState } from "react";
import { Link } from "react-router-dom";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  containmentApi,
  failureReason,
  untilText,
  type ContainmentAction,
} from "../services/containment";
import { useAuthStore } from "../store/authStore";
import { BlockAddressForm } from "../components/BlockAddressForm";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { PartialFreezeWarning } from "../components/PartialFreezeWarning";

const title = (a: ContainmentAction) =>
  a.kind === "process"
    ? `${a.target ?? "Process"} ${a.state === "partial" ? "partly frozen" : "frozen"}`
    : a.kind === "rate_limit"
      ? `${a.target} limited`
      : `${a.target} blocked`;

export function Containment() {
  const isAdmin = useAuthStore((s) => s.user?.role === "admin");
  const { data, isLoading, isError } = useQuery({
    queryKey: ["containment"],
    queryFn: () => containmentApi.list().then((r) => r.data),
    refetchInterval: 15_000,
  });
  const inForce = data?.actions.filter((a) => a.state !== "reverted") ?? [];
  const past = data?.actions.filter((a) => a.state === "reverted") ?? [];

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Containment</h1>
        <p className="mt-1 max-w-2xl text-sm text-slate-400">
          Actions applied to this host after someone approved them. Each one is
          undone when it expires unless it is kept.
        </p>
      </div>

      {isLoading && <p className="text-sm text-slate-400">Loading actions…</p>}
      {isError && (
        <p role="alert" className="text-sm text-red-400">
          Containment could not be loaded, so its current state is unknown.
        </p>
      )}
      {data && !data.target.available && (
        <p
          role="alert"
          className="rounded-lg border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-200"
        >
          Sentinel cannot act on this host right now. New approvals will be
          refused, and expired actions will be undone when the node responder is
          back. Check the node-responder service.
        </p>
      )}
      {data?.target.dry_run && (
        <p className="rounded-lg border border-amber-500/40 bg-amber-500/10 p-4 text-sm text-amber-200">
          Dry run: {data.target.name} does not change anything. Approvals will
          be refused.
        </p>
      )}

      {isAdmin && data?.target.available && !data.target.dry_run && (
        <BlockAddressForm />
      )}

      {data && (
        <section aria-label="In force" className="space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">In force</h2>
          {inForce.length === 0 ? (
            <p className="card p-6 text-sm text-slate-400">
              Nothing is contained.
            </p>
          ) : (
            <ul className="card divide-y divide-slate-700/50">
              {inForce.map((a) => (
                <ActiveRow key={a.action_id} action={a} canAct={isAdmin} />
              ))}
            </ul>
          )}
        </section>
      )}

      {past.length > 0 && (
        <section aria-label="Ended" className="space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">Ended</h2>
          <ul className="card divide-y divide-slate-700/50">
            {past.map((a) => (
              <li
                key={a.action_id}
                className="flex flex-wrap items-baseline gap-x-3 px-5 py-3 text-sm text-slate-400"
              >
                <span className="text-slate-300">{title(a)}</span>
                <span>
                  {a.reason?.startsWith("released")
                    ? a.reason
                    : "expired and undone"}
                </span>
                {a.ended_at && (
                  <span className="ml-auto text-xs">
                    {new Date(a.ended_at).toLocaleString()}
                  </span>
                )}
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

function ActiveRow({
  action,
  canAct,
}: {
  action: ContainmentAction;
  canAct: boolean;
}) {
  const client = useQueryClient();
  const [keeping, setKeeping] = useState(false);
  const change = useMutation({
    mutationFn: (verb: "release" | "keep") =>
      containmentApi[verb](action.action_id),
    onSettled: () => {
      setKeeping(false);
      return client.invalidateQueries({ queryKey: ["containment"] });
    },
  });
  const stuck = action.state === "revert_failed";

  return (
    <li className="px-5 py-4">
      <div className="flex flex-wrap items-center gap-3">
        <div className="min-w-0">
          <p className="font-medium text-slate-100">{title(action)}</p>
          <p className="mt-0.5 text-sm text-slate-400">
            {action.kind === "process" &&
              `pid ${action.pid}, ${action.process_count} process${action.process_count === 1 ? "" : "es"}. `}
            {action.permanent
              ? "Kept until released."
              : `In force ${untilText(action.expires_at)}.`}{" "}
            {action.chain_id && (
              <Link
                to={`/chains/${action.chain_id}`}
                className="text-cyan-300 underline"
              >
                See the attack chain
              </Link>
            )}
          </p>
          {action.state === "partial" && (
            <PartialFreezeWarning action={action} />
          )}
          {stuck && (
            <p className="mt-1 text-sm text-red-400">
              Undoing this failed and is being retried: {action.reason}
            </p>
          )}
          {change.isError && (
            <p role="alert" className="mt-1 text-sm text-red-400">
              {failureReason(change.error)}
            </p>
          )}
        </div>
        {canAct && (
          <div className="ml-auto flex gap-2">
            {!action.permanent && !stuck && (
              <button
                type="button"
                className="btn-secondary"
                disabled={change.isPending}
                onClick={() => setKeeping(true)}
              >
                Keep
              </button>
            )}
            <button
              type="button"
              className="btn-secondary"
              disabled={change.isPending}
              onClick={() => change.mutate("release")}
            >
              Release now
            </button>
          </div>
        )}
      </div>
      <ConfirmDialog
        open={keeping}
        title={`Keep ${title(action)}`}
        confirmLabel="Keep"
        pending={change.isPending}
        onCancel={() => setKeeping(false)}
        onConfirm={() => change.mutate("keep")}
      >
        <p>
          It will no longer be undone on its own. It stays in force until
          someone releases it
          {action.kind === "process" ? " or the host restarts" : ""}.
        </p>
      </ConfirmDialog>
    </li>
  );
}
