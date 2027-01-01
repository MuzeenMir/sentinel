import { useEffect, useMemo, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useMutation, useQuery } from "@tanstack/react-query";
import { ArrowLeft, Pause, Play, Snowflake } from "lucide-react";
import {
  chainsApi,
  type ChainDetail as Chain,
  type ChainNode,
} from "../services/chains";
import {
  ancestorsOf,
  describeCut,
  formatOffset,
  orderedSignals,
  tacticLabel,
  toRows,
  type TimedSignal,
} from "../components/chains/model";
import {
  containmentApi,
  failureReason,
  untilText,
} from "../services/containment";
import { useAuthStore } from "../store/authStore";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { ActionReach } from "../components/ActionReach";
import { PartialFreezeWarning } from "../components/PartialFreezeWarning";
import { ProcessTimeline } from "../components/chains/ProcessTimeline";
import { SignalMark, TacticLanes } from "../components/chains/TacticLanes";

const STEP_MS = 700;

export function ChainDetail() {
  const { id = "" } = useParams();
  const { data, isLoading, isError } = useQuery({
    queryKey: ["chains", id],
    queryFn: () => chainsApi.get(id).then((r) => r.data),
    refetchInterval: 15_000,
  });

  return (
    <div className="mx-auto max-w-7xl space-y-5">
      <Link
        to="/chains"
        className="inline-flex items-center gap-1.5 text-sm text-slate-400 hover:text-slate-200"
      >
        <ArrowLeft className="h-4 w-4" /> Attack chains
      </Link>
      {isLoading && <p className="text-sm text-slate-400">Loading chain…</p>}
      {isError && (
        <p role="alert" className="text-sm text-red-400">
          This chain could not be loaded. It may have been removed.
        </p>
      )}
      {data && <ChainView key={data.chain_id} chain={data} />}
    </div>
  );
}

export function ChainView({ chain }: { chain: Chain }) {
  const { graph } = chain;
  const rows = useMemo(() => toRows(chain), [chain]);
  const signals = useMemo(() => orderedSignals(graph), [graph]);
  const [picked, setPicked] = useState<string | null>(null);
  const [playhead, setPlayhead] = useState<number | null>(null);
  const [playing, setPlaying] = useState(false);

  // Until the reader chooses, follow the live chain: suggested stop, all steps.
  const selected =
    picked ?? graph.best_cut ?? signals[signals.length - 1]?.nodeId ?? null;
  const shown = playhead ?? signals.length;

  useEffect(() => {
    if (!playing) return;
    const timer = setTimeout(() => {
      setPlayhead(Math.min(shown + 1, signals.length));
      if (shown + 1 >= signals.length) setPlaying(false);
    }, STEP_MS);
    return () => clearTimeout(timer);
  }, [playing, shown, signals.length]);

  const node = graph.nodes.find((n) => n.id === selected);
  const cut = selected ? graph.cuts[selected] : undefined;
  const blocked = useMemo(() => new Set(cut?.blocks ?? []), [cut]);
  const lineage = useMemo(
    () => ancestorsOf(graph, selected),
    [graph, selected],
  );
  const prevented = (s: TimedSignal) =>
    blocked.has(s.nodeId) && s.ts > chain.detected_at;
  // At the end, show everything, including plain processes after the last step.
  const until =
    shown >= signals.length ? "9999" : (signals[shown - 1]?.ts ?? "");

  const togglePlay = () => {
    if (!playing && shown >= signals.length) setPlayhead(0);
    setPlaying(!playing);
  };

  return (
    <>
      <header>
        <h1 className="text-2xl font-bold text-white">{chain.title}</h1>
        <p className="mt-1 text-sm text-slate-400">
          <span className="font-mono text-[13px]">{chain.hostname}</span>,{" "}
          {new Date(chain.first_seen).toLocaleString()}. {verdict(chain)}
        </p>
        {chain.status === "merged" && chain.merged_into && (
          <p className="mt-2 text-sm text-slate-300">
            This chain turned out to be part of a larger one.{" "}
            <Link
              className="text-cyan-300 underline"
              to={`/chains/${chain.merged_into}`}
            >
              Open the combined chain
            </Link>
          </p>
        )}
      </header>

      <section aria-label="Replay" className="card p-5">
        <TacticLanes
          signals={signals}
          tactics={chain.tactics}
          startedAt={chain.first_seen}
          detectedAt={chain.detected_at}
          playhead={shown}
          prevented={prevented}
          onSelect={setPicked}
        />
        <div className="mt-4 flex items-center gap-4">
          <button type="button" onClick={togglePlay} className="btn-secondary">
            {playing ? (
              <Pause className="mr-2 h-4 w-4" />
            ) : (
              <Play className="mr-2 h-4 w-4" />
            )}
            {playing ? "Pause" : "Replay"}
          </button>
          <input
            type="range"
            aria-label="Replay position"
            min={0}
            max={signals.length}
            value={shown}
            onChange={(e) => {
              setPlaying(false);
              setPlayhead(Number(e.target.value));
            }}
            className="min-w-0 flex-1 accent-cyan-400"
          />
          <span className="w-28 text-right text-sm tabular-nums text-slate-400">
            Step {shown} of {signals.length}
          </span>
        </div>
        <Legend />
      </section>

      <div className="grid gap-5 lg:grid-cols-[minmax(0,1fr)_22rem]">
        <section aria-label="Processes" className="card overflow-x-auto p-2">
          <ProcessTimeline
            rows={rows}
            artifacts={graph.artifacts}
            startedAt={chain.first_seen}
            detectedAt={chain.detected_at}
            selected={selected}
            lineage={lineage}
            blocked={blocked}
            suggested={graph.best_cut}
            until={until}
            onSelect={setPicked}
          />
          {graph.truncated && (
            <p className="p-3 text-xs text-slate-400">
              Only part of this chain is shown. Some processes were left out.
            </p>
          )}
        </section>
        {node && <NodePanel key={node.id} chain={chain} node={node} />}
      </div>
    </>
  );
}

function verdict(chain: Chain): string {
  const after = formatOffset(chain.first_seen, chain.detected_at).slice(1);
  if (chain.origin === "alert")
    return `Opened by an alert ${after} after the first suspicious step.`;
  const lead = chain.first_alert_at
    ? `, ${formatOffset(chain.detected_at, chain.first_alert_at).slice(1)} before the first alert`
    : "";
  return `Detected ${after} after the first suspicious step${lead}. ${
    chain.first_alert_at ? "" : "No single command alerted."
  }`;
}

function Legend() {
  const items = [
    ["Suspicious step", <SignalMark key="s" />],
    ["Raised an alert", <SignalMark key="a" alert />],
    ["Prevented by the selected stop", <SignalMark key="p" prevented />],
  ] as const;
  return (
    <ul className="mt-4 flex flex-wrap gap-x-5 gap-y-1 text-xs text-slate-400">
      {items.map(([label, mark]) => (
        <li key={label} className="flex items-center gap-2">
          {mark}
          {label}
        </li>
      ))}
    </ul>
  );
}

const FREEZE_MINUTES = 15;

/** Pauses the process and everything it started. Admins only. */
function FreezeButton({ chain, node }: { chain: Chain; node: ChainNode }) {
  const isAdmin = useAuthStore((s) => s.user?.role === "admin");
  const [asking, setAsking] = useState(false);
  const freeze = useMutation({
    mutationFn: () =>
      containmentApi
        .freeze(chain.chain_id, node.id, FREEZE_MINUTES * 60)
        .then((r) => r.data.enforcement_action),
    onSettled: () => setAsking(false),
  });
  if (!isAdmin) return null;
  if (freeze.isSuccess)
    return (
      <>
        <p role="status" className="mt-3 text-sm text-cyan-300">
          Frozen {untilText(freeze.data.expires_at)}.{" "}
          <Link to="/containment" className="underline">
            Manage
          </Link>
        </p>
        <PartialFreezeWarning action={freeze.data} />
      </>
    );
  return (
    <>
      <button
        type="button"
        onClick={() => setAsking(true)}
        className="btn-secondary mt-3"
      >
        <Snowflake className="mr-2 h-4 w-4" />
        Freeze this process
      </button>
      {freeze.isError && (
        <p role="alert" className="mt-2 text-sm text-red-400">
          Not frozen: {failureReason(freeze.error)}
        </p>
      )}
      <ConfirmDialog
        open={asking}
        title={`Freeze ${node.name} (pid ${node.pid})`}
        confirmLabel="Freeze"
        pending={freeze.isPending}
        onCancel={() => setAsking(false)}
        onConfirm={() => freeze.mutate()}
      >
        <p>
          This pauses the process and everything it started on {chain.hostname}.
          Nothing is lost: it resumes where it was after {FREEZE_MINUTES}{" "}
          minutes, or when you release it.
        </p>
        <p>
          While paused it cannot respond, so anything that depends on it will
          wait.
        </p>
        <ActionReach
          intended={{ chain_id: chain.chain_id, node_id: node.id }}
        />
      </ConfirmDialog>
    </>
  );
}

function NodePanel({ chain, node }: { chain: Chain; node: ChainNode }) {
  const { graph } = chain;
  const cut = graph.cuts[node.id];
  const events = new Set(node.signals.map((s) => s.event_id));
  const alerts = chain.alerts.filter((a) => events.has(a.source_event_id));
  const source = graph.artifacts.find((a) => a.to === node.id);
  const writer = graph.nodes.find((n) => n.id === source?.from);

  return (
    <aside aria-label="Selected process" className="card h-fit space-y-5 p-5">
      <div>
        <h2 className="font-mono text-base font-semibold text-white">
          {node.ghost ? "Unseen process" : node.name}
        </h2>
        <p className="mt-0.5 text-xs text-slate-400">
          pid {node.pid}
          {node.uid !== null && `, uid ${node.uid}`}
          {node.inferred && ". Parent inferred from the login session"}
        </p>
      </div>

      <div>
        <h3 className="text-sm font-semibold text-slate-200">
          If this had been stopped
        </h3>
        <p className="mt-1 text-sm text-slate-300">
          {describeCut(node, cut, chain.detected_at)}
        </p>
        {!!cut?.prevented && (
          <p className="mt-2 text-xs text-slate-500">
            {cut.inferred &&
              "This relies on a parent link that was inferred, not observed. "}
            Assumes no second attempt by another route.
          </p>
        )}
        {!node.ghost && <FreezeButton chain={chain} node={node} />}
      </div>

      {node.commands.length > 0 && (
        <div>
          <h3 className="text-sm font-semibold text-slate-200">
            {node.commands.length > 1 ? "Commands, in order" : "Command"}
          </h3>
          {node.commands.map((c, i) => (
            <pre
              key={`${c.ts}-${i}`}
              className="mt-1.5 max-h-48 overflow-auto whitespace-pre-wrap break-all rounded-md bg-slate-950 p-3 font-mono text-xs text-slate-300"
            >
              {c.argv.join(" ") || c.exe}
            </pre>
          ))}
        </div>
      )}

      {source && (
        <p className="text-sm text-slate-300">
          Runs{" "}
          <span className="break-all font-mono text-[13px]">{source.path}</span>
          , written by {writer?.name ?? "another process"}{" "}
          {formatOffset(source.written, source.run).slice(1)} earlier.
        </p>
      )}

      {node.signals.length > 0 && (
        <div>
          <h3 className="text-sm font-semibold text-slate-200">
            Why it is suspicious
          </h3>
          <ul className="mt-1.5 space-y-2">
            {node.signals.map((s) => (
              <li key={`${s.event_id}-${s.technique}`} className="text-sm">
                <span className="text-slate-200">{s.name}</span>
                <span className="block text-xs text-slate-400">
                  {tacticLabel(s.tactic)}, {s.technique}
                  {s.alert ? ", alert level" : ", weak on its own"}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {alerts.map((a) => (
        <div key={a.id}>
          <h3 className="text-sm font-semibold text-slate-200">Alert {a.id}</h3>
          <p className="mt-1 text-sm text-slate-300">{a.summary}</p>
          {a.triage_text && (
            <p className="mt-1 whitespace-pre-wrap text-sm text-slate-400">
              {a.triage_text}
            </p>
          )}
        </div>
      ))}
    </aside>
  );
}
