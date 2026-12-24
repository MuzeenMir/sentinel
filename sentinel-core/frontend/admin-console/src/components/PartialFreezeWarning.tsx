import type { MissedByFreeze } from "../services/containment";

const WHY = {
  "": "",
  growing: "It was still starting new processes.",
  exited:
    "Something ended while it was being frozen, and what it started may still be running.",
  timeout: "There was not enough time to check everything.",
};

function warning({ not_stopped, incomplete }: MissedByFreeze): string | null {
  const count = not_stopped?.length ?? 0;
  const more = WHY[incomplete ?? ""];
  if (!count) return more && `Partly frozen. ${more}`;
  const processes = `${count} process${count === 1 ? "" : "es"}`;
  return `Partly frozen: ${processes} still running. ${more}`.trim();
}

/** Says what a freeze did not reach, or nothing if it reached everything. */
export function PartialFreezeWarning({ action }: { action: MissedByFreeze }) {
  const text = warning(action);
  if (!text) return null;
  return (
    <p
      role="alert"
      className="mt-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-sm text-amber-200"
    >
      {text}
    </p>
  );
}
