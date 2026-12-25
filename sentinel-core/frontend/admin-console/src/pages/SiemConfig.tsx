import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AddIntegrationForm } from "../components/AddIntegrationForm";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { failureReason } from "../services/containment";
import {
  integrationsApi,
  typeLabel,
  type Integration,
} from "../services/integrations";
import { useAuthStore } from "../store/authStore";

const alerts = (n: number) => `${n} alert${n === 1 ? "" : "s"}`;
const at = (iso: string) => new Date(iso).toLocaleString();

export function SiemConfig() {
  const isAdmin = useAuthStore((s) => s.user?.role === "admin");
  const { data, isLoading, error } = useQuery({
    queryKey: ["integrations"],
    queryFn: () => integrationsApi.list().then((r) => r.data),
    refetchInterval: 15_000,
  });

  return (
    <div className="mx-auto max-w-4xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">SIEM / Integrations</h1>
        <p className="mt-1 max-w-2xl text-sm text-slate-400">
          Sends the alerts and attack chains found on this host to other systems.
          Each one gets those found after it was added. Command arguments are
          never sent.
        </p>
      </div>

      {isLoading && (
        <p className="text-sm text-slate-400">Loading integrations…</p>
      )}
      {error && (
        <p role="alert" className="text-sm text-red-400">
          The integrations could not be loaded. {failureReason(error)}
        </p>
      )}

      {!!data?.unreadable && (
        <p
          role="alert"
          className="rounded-lg border border-red-500/40 bg-red-500/10 p-4 text-sm text-red-200"
        >
          {data.unreadable} stored integration
          {data.unreadable === 1 ? "" : "s"} cannot be read, so no alerts are
          sent there. This happens when SENTINEL_SECRET_KEK has changed. Restore
          the old key, or set them up again.
        </p>
      )}

      {data && isAdmin && <AddIntegrationForm />}

      {data && (
        <section aria-label="Integrations" className="space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">Integrations</h2>
          {data.integrations.length === 0 ? (
            <p className="card p-6 text-sm text-slate-400">
              Alerts are not sent anywhere. They are only shown in this console.
            </p>
          ) : (
            <ul className="card divide-y divide-slate-700/50">
              {data.integrations.map((one) => (
                <Row key={one.id} integration={one} canAct={isAdmin} />
              ))}
            </ul>
          )}
        </section>
      )}
    </div>
  );
}

function Row({
  integration,
  canAct,
}: {
  integration: Integration;
  canAct: boolean;
}) {
  const client = useQueryClient();
  const [removing, setRemoving] = useState(false);
  const test = useMutation({
    mutationFn: () => integrationsApi.test(integration.id).then((r) => r.data),
  });
  const remove = useMutation({
    mutationFn: () => integrationsApi.remove(integration.id),
    onSettled: () => {
      setRemoving(false);
      return client.invalidateQueries({ queryKey: ["integrations"] });
    },
  });
  const { name, type, destination, min_severity, pending } = integration;

  return (
    <li className="px-5 py-4">
      <div className="flex flex-wrap items-center gap-3">
        <div className="min-w-0">
          <p className="font-medium text-slate-100">{name}</p>
          <p className="mt-0.5 break-words text-sm text-slate-400">
            {typeLabel(type)}
            {destination && ` to ${destination}`}, {min_severity}
            {min_severity === "critical" ? " only" : " and above"}.{" "}
            {integration.last_success
              ? `Last sent ${at(integration.last_success)}.`
              : "Nothing sent yet."}
            {pending === null && " The number of waiting alerts is unknown."}
            {!integration.last_error &&
              !!pending &&
              ` ${alerts(pending)} waiting.`}
          </p>
          {integration.last_error && (
            <p className="mt-1 text-sm text-red-400">
              Sending fails: {integration.last_error}.{" "}
              {!!pending && `${alerts(pending)} waiting. `}It is being retried.
            </p>
          )}
          {integration.refused > 0 && (
            <p className="mt-1 text-sm text-red-400">
              The receiver refused {alerts(integration.refused)}, last{" "}
              {integration.last_refused}. Look in Alerts for what it was.
            </p>
          )}
          {integration.reduced > 0 && (
            <p className="mt-1 text-sm text-amber-200">
              The receiver took {alerts(integration.reduced)} only without
              details, last {integration.last_reduced}.
            </p>
          )}
          {test.data && (
            <p
              role="status"
              className={`mt-1 text-sm ${test.data.success ? "text-green-400" : "text-red-400"}`}
            >
              {test.data.success ? "" : "Test failed: "}
              {test.data.message}.
            </p>
          )}
          {(test.error || remove.error) && (
            <p role="alert" className="mt-1 text-sm text-red-400">
              {failureReason(test.error ?? remove.error)}
            </p>
          )}
        </div>
        {canAct && (
          <div className="ml-auto flex gap-2">
            <button
              type="button"
              className="btn-secondary"
              disabled={test.isPending}
              onClick={() => test.mutate()}
            >
              {test.isPending ? "Testing…" : "Test"}
            </button>
            <button
              type="button"
              className="btn-secondary"
              disabled={remove.isPending}
              onClick={() => setRemoving(true)}
            >
              Remove
            </button>
          </div>
        )}
      </div>
      <ConfirmDialog
        open={removing}
        title={`Remove ${name}`}
        confirmLabel="Remove"
        pending={remove.isPending}
        onCancel={() => setRemoving(false)}
        onConfirm={() => remove.mutate()}
      >
        <p>
          No more alerts are sent there
          {pending ? `, and ${alerts(pending)} waiting will not be` : ""}. To
          add it again you need its settings, which are deleted.
        </p>
      </ConfirmDialog>
    </li>
  );
}
