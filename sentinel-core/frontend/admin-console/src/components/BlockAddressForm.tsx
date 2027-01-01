import { useState, type FormEvent } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { containmentApi, failureReason } from "../services/containment";
import { ActionReach } from "./ActionReach";
import { ConfirmDialog } from "./ConfirmDialog";

const DURATIONS = [
  { seconds: 900, label: "15 minutes" },
  { seconds: 3600, label: "1 hour" },
  { seconds: 86400, label: "24 hours" },
];

/** For an admin who already knows the address, without waiting for an alert. */
export function BlockAddressForm() {
  const client = useQueryClient();
  const [address, setAddress] = useState("");
  const [reason, setReason] = useState("");
  const [seconds, setSeconds] = useState(3600);
  const [asking, setAsking] = useState(false);
  const block = useMutation({
    mutationFn: () =>
      containmentApi.block(address.trim(), reason.trim(), seconds),
    onSuccess: () => {
      setAddress("");
      setReason("");
    },
    onSettled: () => {
      setAsking(false);
      return client.invalidateQueries({ queryKey: ["containment"] });
    },
  });
  const duration = DURATIONS.find((d) => d.seconds === seconds)?.label;

  const ask = (event: FormEvent) => {
    event.preventDefault();
    block.reset();
    setAsking(true);
  };

  return (
    <section aria-label="Block an address" className="card p-5">
      <h2 className="text-sm font-semibold text-slate-200">Block an address</h2>
      <form onSubmit={ask} className="mt-3 flex flex-wrap items-end gap-3">
        <label className="min-w-48 flex-1 text-sm text-slate-400">
          Address or network
          <input
            className="input-field mt-1"
            value={address}
            onChange={(e) => setAddress(e.target.value)}
            placeholder="203.0.113.9 or 203.0.113.0/24"
            autoComplete="off"
            spellCheck={false}
            required
          />
        </label>
        <label className="min-w-48 flex-1 text-sm text-slate-400">
          Reason, for the audit log
          <input
            className="input-field mt-1"
            value={reason}
            onChange={(e) => setReason(e.target.value)}
            minLength={3}
            maxLength={200}
            required
          />
        </label>
        <label className="text-sm text-slate-400">
          For
          <select
            className="input-field mt-1"
            value={seconds}
            onChange={(e) => setSeconds(Number(e.target.value))}
          >
            {DURATIONS.map((d) => (
              <option key={d.seconds} value={d.seconds}>
                {d.label}
              </option>
            ))}
          </select>
        </label>
        <button type="submit" className="btn-danger" disabled={block.isPending}>
          Block
        </button>
      </form>
      {block.isError && (
        <p role="alert" className="mt-3 text-sm text-red-400">
          Not blocked. {failureReason(block.error)}
        </p>
      )}
      <ConfirmDialog
        open={asking}
        title={`Block ${address.trim()}`}
        confirmLabel="Block"
        pending={block.isPending}
        onCancel={() => setAsking(false)}
        onConfirm={() => block.mutate()}
      >
        <p>
          This host will neither send traffic to it nor accept any from it for{" "}
          {duration}. If you reach this host from there, you will be cut off
          until then.
        </p>
        <ActionReach intended={{ address: address.trim() }} />
      </ConfirmDialog>
    </section>
  );
}
