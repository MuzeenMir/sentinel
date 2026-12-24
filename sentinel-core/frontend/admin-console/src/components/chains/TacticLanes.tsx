import type { TimedSignal } from "./model";
import { formatOffset, tacticLabel } from "./model";

const LANE = 24;
const TOP = 6;

interface Props {
  signals: TimedSignal[];
  tactics: string[];
  startedAt: string;
  detectedAt: string;
  /** Signals beyond this count have not happened yet in the replay. */
  playhead: number;
  prevented: (s: TimedSignal) => boolean;
  onSelect: (nodeId: string) => void;
}

/**
 * Which kind of activity happened at each step. Steps are evenly spaced: real
 * gaps run from milliseconds to minutes, and a time axis would crush the
 * bursts where most of an attack happens.
 */
export function TacticLanes({
  signals,
  tactics,
  startedAt,
  detectedAt,
  playhead,
  prevented,
  onSelect,
}: Props) {
  const height = TOP * 2 + tactics.length * LANE;
  const x = (i: number) => ((i + 0.5) / signals.length) * 100;
  const firstAfter = signals.findIndex((s) => s.ts > detectedAt);
  const boundary =
    firstAfter > 0 ? (firstAfter / signals.length) * 100 : undefined;

  return (
    <div className="flex gap-3">
      <div aria-hidden className="shrink-0" style={{ paddingTop: TOP }}>
        {tactics.map((t) => (
          <div
            key={t}
            className="flex items-center justify-end text-xs text-slate-400"
            style={{ height: LANE }}
          >
            {tacticLabel(t)}
          </div>
        ))}
      </div>
      <div className="relative min-w-0 flex-1" style={{ height }}>
        {tactics.map((t, lane) => (
          <div
            key={t}
            aria-hidden
            className="absolute inset-x-0 border-t border-slate-800"
            style={{ top: TOP + lane * LANE + LANE / 2 }}
          />
        ))}
        {boundary !== undefined && (
          <div
            aria-hidden
            className="absolute inset-y-0 border-l border-dashed border-cyan-500/60"
            style={{ left: `${boundary}%` }}
          />
        )}
        {signals.map((s, i) => {
          const lane = tactics.indexOf(s.tactic);
          const gone = prevented(s);
          const label = `Step ${i + 1}, ${tacticLabel(s.tactic)}: ${s.name}, ${formatOffset(startedAt, s.ts)}${gone ? ", prevented" : ""}`;
          return (
            <button
              key={`${s.event_id}-${s.technique}`}
              type="button"
              title={label}
              aria-label={label}
              onClick={() => onSelect(s.nodeId)}
              className="absolute flex h-6 w-6 -translate-x-1/2 -translate-y-1/2 items-center justify-center rounded focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400"
              style={{
                left: `${x(i)}%`,
                top: TOP + lane * LANE + LANE / 2,
                opacity: i < playhead ? 1 : 0.15,
              }}
            >
              <SignalMark alert={s.alert} prevented={gone} />
            </button>
          );
        })}
      </div>
    </div>
  );
}

/** Shape carries the meaning; colour only reinforces it. */
export function SignalMark({
  alert,
  prevented,
}: {
  alert?: boolean;
  prevented?: boolean;
}) {
  const shape = alert ? "rotate-45 rounded-[1px]" : "rounded-full";
  const fill = prevented
    ? "border-2 border-dashed border-slate-400 bg-slate-950"
    : alert
      ? "bg-red-500 ring-2 ring-slate-950"
      : "bg-slate-200 ring-2 ring-slate-950";
  return <span aria-hidden className={`block h-2.5 w-2.5 ${shape} ${fill}`} />;
}
