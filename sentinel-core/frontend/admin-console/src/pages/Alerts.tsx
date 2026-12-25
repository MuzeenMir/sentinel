import { useState } from "react";
import { Link } from "react-router-dom";
import {
  keepPreviousData,
  useMutation,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { isAxiosError } from "axios";
import {
  alertsApi,
  type AlertStatus,
  type NodeAlert,
  type Verb,
} from "../services/alerts";
import { failureReason } from "../services/containment";
import { ExpectedActivity, MarkExpected } from "../components/ExpectedActivity";
import { useIsAdmin } from "../store/authStore";

const PAGE_SIZE = 25;

const SEVERITY_BADGE: Record<string, string> = {
  critical: "badge-critical",
  high: "badge-high",
  medium: "badge-medium",
  low: "badge-low",
};

const STATUS: Record<AlertStatus, { label: string; tone: string }> = {
  new: { label: "New", tone: "text-blue-400" },
  acknowledged: { label: "Acknowledged", tone: "text-yellow-400" },
  resolved: { label: "Resolved", tone: "text-green-400" },
};
const STATUSES = Object.keys(STATUS) as AlertStatus[];

/** Every alert the detector raised on this node, and what was done about it. */
export function Alerts() {
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const [page, setPage] = useState(0);
  // Set while looking at the single alerts of one entry.
  const [group, setGroup] = useState<NodeAlert>();

  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["node-alerts", severity, status, page, group?.kind],
    queryFn: () =>
      alertsApi
        .list({
          severity: severity || undefined,
          status: status || undefined,
          limit: PAGE_SIZE,
          offset: page * PAGE_SIZE,
          ...(group ? { kind: group.kind } : { grouped: true }),
        })
        .then((r) => r.data),
    placeholderData: keepPreviousData,
    refetchInterval: 15_000,
  });

  const forbidden = isAxiosError(error) && error.response?.status === 403;
  const showEach = (value?: NodeAlert) => {
    setGroup(value);
    setStatus(value?.status ?? "");
    setPage(0);
  };
  const pages = Math.max(1, Math.ceil((data?.total ?? 0) / PAGE_SIZE));
  const filter = (set: (value: string) => void) => (value: string) => {
    set(value);
    setPage(0);
  };

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-white">Alerts</h1>
        <p className="mt-1 max-w-2xl text-sm text-slate-400">
          Single commands on this host that crossed the alert threshold, newest
          first. Repeats are shown as one.
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-3">
        <Filter
          label="Severity"
          value={severity}
          onChange={filter(setSeverity)}
          all="All severities"
          options={Object.keys(SEVERITY_BADGE).map((s) => [s, s])}
        />
        <Filter
          label="Status"
          value={status}
          onChange={filter(setStatus)}
          all="All statuses"
          options={STATUSES.map((s) => [
            s,
            data
              ? `${STATUS[s].label} (${data.by_status[s]})`
              : STATUS[s].label,
          ])}
        />
      </div>

      {group && (
        <div className="flex flex-wrap items-start gap-3">
          <button
            type="button"
            className="btn-secondary"
            onClick={() => showEach()}
          >
            Back to all alerts
          </button>
          <Handle alert={group} many onDone={() => showEach()} />
        </div>
      )}

      {isLoading && <p className="text-sm text-slate-400">Loading alerts…</p>}
      {isError && (
        <p role="alert" className="text-sm text-red-400">
          {forbidden
            ? "Your role cannot view alerts, because they show other users' commands."
            : "Alerts could not be loaded. Check that the API gateway can reach the database."}
        </p>
      )}
      {!isError && data?.alerts.length === 0 && (
        <div className="card p-8 text-center text-sm text-slate-400">
          {severity || status
            ? "No alerts match these filters."
            : page > 0
              ? "No alerts on this page."
              : "No alerts have been raised on this node."}
        </div>
      )}
      {!isError && !!data?.alerts.length && (
        <ul aria-label="Alerts" className="card divide-y divide-slate-700/50">
          {data.alerts.map((alert) => (
            <AlertRow
              key={alert.id}
              alert={alert}
              onShowEach={() => showEach(alert)}
            />
          ))}
        </ul>
      )}

      {!isError && data && (pages > 1 || page > 0) && (
        <nav aria-label="Pages" className="flex items-center gap-4 text-sm">
          <button
            type="button"
            className="btn-secondary"
            disabled={page === 0}
            onClick={() => setPage(page - 1)}
          >
            Newer
          </button>
          <span className="text-slate-400">
            Page {page + 1} of {pages}
          </span>
          <button
            type="button"
            className="btn-secondary"
            disabled={page + 1 >= pages}
            onClick={() => setPage(page + 1)}
          >
            Older
          </button>
        </nav>
      )}

      {!isError && data && <ExpectedActivity />}
    </div>
  );
}

function Filter({
  label,
  value,
  onChange,
  all,
  options,
}: {
  label: string;
  value: string;
  onChange: (value: string) => void;
  all: string;
  options: string[][];
}) {
  return (
    <select
      aria-label={label}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      className="select-field capitalize"
    >
      <option value="">{all}</option>
      {options.map(([key, text]) => (
        <option key={key} value={key}>
          {text}
        </option>
      ))}
    </select>
  );
}

function AlertRow({
  alert,
  onShowEach,
}: {
  alert: NodeAlert;
  onShowEach: () => void;
}) {
  const times = alert.times ?? 1;
  // Different commands are not waved through together without being seen.
  const differ = (alert.commands ?? 1) > 1;
  const { label, tone } = STATUS[alert.status];
  const isAdmin = useIsAdmin();
  const [marking, setMarking] = useState(false);

  return (
    <li className="px-5 py-4">
      <div className="flex flex-wrap items-center gap-3">
        <span className={SEVERITY_BADGE[alert.severity] ?? "badge-info"}>
          {alert.severity}
        </span>
        <span className="font-mono text-sm font-medium text-slate-100">
          {alert.comm ?? "unknown command"}
        </span>
        <span className="font-mono text-[13px] text-slate-400">
          {alert.hostname ?? "unknown host"}
        </span>
        <span className="ml-auto text-xs text-slate-400">
          {new Date(alert.created_at).toLocaleString()}
        </span>
      </div>
      <p className="mt-1.5 break-words text-sm text-slate-300">
        {alert.summary}
      </p>
      {alert.command && (
        <p className="mt-1.5 break-all rounded bg-slate-950/60 px-2 py-1 font-mono text-[13px] text-slate-300">
          {alert.command}
        </p>
      )}
      {times > 1 && (
        <p className="mt-1.5 text-sm text-slate-400">
          This is the latest of {times} since{" "}
          {new Date(alert.first_at!).toLocaleString()}
          {(alert.commands ?? 0) > 1 &&
            `, with ${alert.commands} different commands`}
          .{" "}
          <button
            type="button"
            className="text-cyan-300 underline"
            onClick={onShowEach}
          >
            Show each
          </button>
          {differ && alert.status !== "resolved" && " to handle them."}
        </p>
      )}
      {alert.triage_text && (
        <details className="mt-1.5 text-sm text-slate-400">
          <summary className="cursor-pointer text-slate-300">
            Explanation
          </summary>
          <p className="mt-1 whitespace-pre-wrap">{alert.triage_text}</p>
        </details>
      )}
      <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-2 text-sm">
        <span className={tone}>
          {label}
          {alert.changed_by && ` by ${alert.changed_by}`}
        </span>
        {alert.chain && (
          <Link
            to={`/chains/${alert.chain.chain_id}`}
            className="text-cyan-300 underline"
          >
            Attack chain: {alert.chain.title}
          </Link>
        )}
        {alert.status !== "resolved" && (
          <span className="ml-auto flex flex-wrap gap-2">
            {isAdmin && alert.could_be_expected && !marking && (
              <button
                type="button"
                className="btn-secondary"
                onClick={() => setMarking(true)}
              >
                This is expected…
              </button>
            )}
            {!differ && <Handle alert={alert} many={times > 1} />}
          </span>
        )}
      </div>
      {marking && alert.could_be_expected && (
        <MarkExpected
          found={alert.could_be_expected}
          onDone={() => setMarking(false)}
        />
      )}
    </li>
  );
}

/** Buttons for one alert, or for ``many``: all that a grouped entry stands for. */
function Handle({
  alert,
  many,
  onDone,
}: {
  alert: NodeAlert;
  many: boolean;
  onDone?: () => void;
}) {
  const client = useQueryClient();
  const change = useMutation({
    mutationFn: (verb: Verb) =>
      alertsApi.change(alert.id, verb, many ? alert.status : undefined),
    onSuccess: onDone,
    onSettled: () => client.invalidateQueries({ queryKey: ["node-alerts"] }),
  });
  const all = many ? ` all ${alert.times}` : "";
  if (alert.status === "resolved") return null;
  return (
    <>
      {alert.status === "new" && (
        <button
          type="button"
          className="btn-secondary"
          disabled={change.isPending}
          onClick={() => change.mutate("acknowledge")}
        >
          Acknowledge{all}
        </button>
      )}
      <button
        type="button"
        className="btn-secondary"
        disabled={change.isPending}
        onClick={() => change.mutate("resolve")}
      >
        Resolve{all}
      </button>
      {change.isError && (
        <p role="alert" className="w-full text-sm text-red-400">
          Not saved: {failureReason(change.error)}
        </p>
      )}
    </>
  );
}
