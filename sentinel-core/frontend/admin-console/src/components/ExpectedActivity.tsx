import { useState, type FormEvent } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { failureReason } from "../services/containment";
import { expectedApi } from "../services/expected";
import { useIsAdmin } from "../store/authStore";

const DURATIONS = [
  { days: 7, label: "7 days" },
  { days: 30, label: "30 days" },
  { days: 90, label: "90 days" },
  { days: 365, label: "1 year" },
];
const KEY = ["expected-activity"];

/** Says of one alert that the same thing is normal from now on. */
export function MarkExpected({
  found,
  onDone,
}: {
  found: { path: string; uid: number };
  onDone: () => void;
}) {
  const client = useQueryClient();
  const [path, setPath] = useState(found.path);
  const [reason, setReason] = useState("");
  const [days, setDays] = useState(30);
  const add = useMutation({
    mutationFn: () =>
      expectedApi.add({
        path: path.trim(),
        uid: found.uid,
        reason: reason.trim(),
        days,
      }),
    onSuccess: async () => {
      await client.invalidateQueries({ queryKey: KEY });
      onDone();
    },
  });

  const submit = (event: FormEvent) => {
    event.preventDefault();
    add.mutate();
  };

  return (
    <form
      onSubmit={submit}
      aria-label="Expected activity"
      className="mt-3 space-y-3 rounded-lg border border-slate-700 p-4"
    >
      <p className="max-w-2xl text-sm text-slate-400">
        From now on, user id {found.uid} can start programs and make files
        executable in this directory without an alert, whatever they are called.
        Other findings there, such as a reverse shell or a setuid bit, still
        raise one.
      </p>
      <div className="flex flex-wrap items-end gap-3">
        <label className="min-w-56 flex-1 text-sm text-slate-400">
          Directory
          <input
            className="input-field mt-1 font-mono"
            value={path}
            onChange={(e) => setPath(e.target.value)}
            placeholder="/tmp/build/"
            autoComplete="off"
            spellCheck={false}
            required
          />
        </label>
        <label className="min-w-56 flex-1 text-sm text-slate-400">
          Reason, for the audit log
          <input
            className="input-field mt-1"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            minLength={3}
            maxLength={500}
            required
          />
        </label>
        <label className="text-sm text-slate-400">
          For
          <select
            className="input-field mt-1"
            value={days}
            onChange={(e) => setDays(Number(e.target.value))}
          >
            {DURATIONS.map((d) => (
              <option key={d.days} value={d.days}>
                {d.label}
              </option>
            ))}
          </select>
        </label>
        <button type="submit" className="btn-primary" disabled={add.isPending}>
          Save
        </button>
        <button type="button" className="btn-secondary" onClick={onDone}>
          Cancel
        </button>
      </div>
      <p className="text-xs text-slate-400">
        It has to be below /tmp, /var/tmp or /dev/shm. If part of the name
        changes every time, end it with a *, as in /tmp/pip-*
      </p>
      {add.isError && (
        <p role="alert" className="text-sm text-red-400">
          Not saved: {failureReason(add.error)}
        </p>
      )}
    </form>
  );
}

/** What currently raises no alert. Absent while there is nothing. */
export function ExpectedActivity() {
  const client = useQueryClient();
  const isAdmin = useIsAdmin();
  const { data, isError } = useQuery({
    queryKey: KEY,
    queryFn: () => expectedApi.list().then((r) => r.data.entries),
    refetchInterval: 60_000,
  });
  const end = useMutation({
    mutationFn: expectedApi.end,
    onSettled: () => client.invalidateQueries({ queryKey: KEY }),
  });

  if (isError) {
    return (
      <p role="alert" className="text-sm text-red-400">
        What is set as expected activity could not be loaded.
      </p>
    );
  }
  if (!data?.length) return null;
  return (
    <section aria-label="Expected activity" className="card p-5">
      <h2 className="text-sm font-semibold text-slate-200">
        Expected activity
      </h2>
      <p className="mt-1 text-sm text-slate-400">
        Starting programs here raises no alert for this user.
      </p>
      <ul className="mt-3 divide-y divide-slate-700/50">
        {data.map((entry) => (
          <li
            key={entry.id}
            className="flex flex-wrap items-center gap-x-4 gap-y-1 py-3 text-sm"
          >
            <div className="min-w-0 flex-1">
              <p className="break-all text-slate-100">
                <span className="font-mono">{entry.path}</span> by user id{" "}
                {entry.uid}
              </p>
              <p className="break-words text-slate-400">
                {entry.reason}. Set by {entry.created_by} until{" "}
                {new Date(entry.ends_at).toLocaleDateString()}.{" "}
                {entry.last_used_at
                  ? `Used ${entry.times_used} times, last ${new Date(entry.last_used_at).toLocaleString()}.`
                  : "Not used yet."}
              </p>
            </div>
            {isAdmin && (
              <button
                type="button"
                className="btn-secondary"
                aria-label={`Alert again on ${entry.path}`}
                disabled={end.isPending}
                onClick={() => end.mutate(entry.id)}
              >
                Alert again
              </button>
            )}
          </li>
        ))}
      </ul>
      {end.isError && (
        <p role="alert" className="mt-2 text-sm text-red-400">
          Not changed: {failureReason(end.error)}
        </p>
      )}
    </section>
  );
}
