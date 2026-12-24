import { Fragment } from "react";
import type { ChainArtifact } from "../../services/chains";
import type { Row } from "./model";
import { commandLine, formatOffset } from "./model";
import { SignalMark } from "./TacticLanes";

const ROW = 36;
const DIVIDER = 32;
const INDENT = 18;
const MAX_INDENT = 10;

interface Props {
  rows: Row[];
  artifacts: ChainArtifact[];
  startedAt: string;
  detectedAt: string;
  selected: string | null;
  lineage: Set<string>;
  blocked: Set<string>;
  suggested: string | null;
  /** ISO time of the replay position; later rows are dimmed. */
  until: string;
  onSelect: (id: string) => void;
}

const railX = (depth: number) => 12 + Math.min(depth, MAX_INDENT) * INDENT;

/** Every process in start order, with rails showing which one started which. */
export function ProcessTimeline({
  rows,
  artifacts,
  startedAt,
  detectedAt,
  selected,
  lineage,
  blocked,
  suggested,
  until,
  onSelect,
}: Props) {
  const firstAfter = rows.findIndex((r) => r.afterDetection);
  const dividerAt = firstAfter === -1 ? rows.length : firstAfter;
  const y = (i: number) => i * ROW + ROW / 2 + (i >= dividerAt ? DIVIDER : 0);
  const index = new Map(rows.map((r, i) => [r.node.id, i]));
  const gutter = railX(Math.max(0, ...rows.map((r) => r.depth))) + INDENT;
  const height = rows.length * ROW + DIVIDER;

  return (
    <div className="relative" style={{ height }}>
      <svg
        aria-hidden
        className="pointer-events-none absolute left-20 top-0"
        width={gutter}
        height={height}
      >
        {rows.map(({ node, depth }, i) => {
          const p = node.parent ? index.get(node.parent) : undefined;
          if (p === undefined) return null;
          const from = railX(rows[p].depth);
          const to = Math.max(railX(depth), from + 6);
          const lit = lineage.has(node.id) && lineage.has(rows[p].node.id);
          return (
            <path
              key={node.id}
              d={`M${from} ${y(p)} V${y(i) - 6} Q${from} ${y(i)} ${from + 6} ${y(i)} H${to}`}
              fill="none"
              strokeWidth={lit ? 2 : 1.5}
              strokeDasharray={node.inferred ? "3 3" : undefined}
              className={lit ? "stroke-cyan-400" : "stroke-slate-600"}
            />
          );
        })}
      </svg>

      <ol>
        {rows.map(({ node, depth }, i) => {
          const isBlocked = blocked.has(node.id);
          const isSelected = node.id === selected;
          const alert = node.signals.some((s) => s.alert);
          const source = artifacts.find((a) => a.to === node.id);
          return (
            <Fragment key={node.id}>
              {i === dividerAt && (
                <Divider startedAt={startedAt} detectedAt={detectedAt} />
              )}
              <li
                style={{ height: ROW, opacity: node.start <= until ? 1 : 0.2 }}
              >
                <button
                  type="button"
                  aria-pressed={isSelected}
                  onClick={() => onSelect(node.id)}
                  className={`flex h-full w-full items-center rounded-md text-left focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-400 ${
                    isSelected ? "bg-cyan-500/10" : "hover:bg-slate-800/60"
                  }`}
                >
                  <span className="w-20 shrink-0 pl-2 text-xs tabular-nums text-slate-500">
                    {formatOffset(startedAt, node.start)}
                  </span>
                  <span
                    className="relative h-full shrink-0"
                    style={{ width: gutter }}
                  >
                    <span
                      className="absolute top-1/2 flex h-4 w-4 -translate-x-1/2 -translate-y-1/2 items-center justify-center"
                      style={{ left: railX(depth) }}
                    >
                      {node.signals.length ? (
                        <SignalMark alert={alert} prevented={isBlocked} />
                      ) : (
                        <span
                          className={`block h-2 w-2 rounded-full border border-slate-500 bg-slate-950 ${node.ghost ? "border-dashed" : ""}`}
                        />
                      )}
                    </span>
                  </span>
                  <span
                    className={`min-w-0 flex-1 truncate font-mono text-[13px] ${
                      isBlocked
                        ? "text-slate-500 line-through"
                        : node.ghost
                          ? "italic text-slate-500"
                          : node.signals.length
                            ? "text-slate-100"
                            : "text-slate-400"
                    }`}
                  >
                    {commandLine(node)}
                  </span>
                  <span className="ml-3 hidden shrink-0 items-center gap-2 pr-3 text-xs text-slate-400 md:flex">
                    {source && <span>runs a file written earlier</span>}
                    {node.signals[0]?.name}
                    {node.signals.length > 1 && ` +${node.signals.length - 1}`}
                    {node.id === suggested && (
                      <span className="rounded border border-cyan-500/40 px-1.5 py-0.5 text-cyan-300">
                        Best place to stop
                      </span>
                    )}
                    {isBlocked && (
                      <span className="rounded border border-slate-600 px-1.5 py-0.5 text-slate-300">
                        Prevented
                      </span>
                    )}
                  </span>
                </button>
              </li>
            </Fragment>
          );
        })}
        {dividerAt === rows.length && (
          <Divider startedAt={startedAt} detectedAt={detectedAt} />
        )}
      </ol>
    </div>
  );
}

function Divider({
  startedAt,
  detectedAt,
}: {
  startedAt: string;
  detectedAt: string;
}) {
  return (
    <li
      className="relative flex items-center gap-3"
      style={{ height: DIVIDER }}
    >
      <span className="w-20 shrink-0 pl-2 text-xs tabular-nums text-cyan-300">
        {formatOffset(startedAt, detectedAt)}
      </span>
      <span className="z-10 rounded bg-slate-950 px-2 text-xs font-medium text-cyan-300">
        Detected here
      </span>
      <span aria-hidden className="h-px flex-1 bg-cyan-500/40" />
    </li>
  );
}
