import { type ReactNode } from "react";
import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import {
  Bar,
  BarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { chainsApi, type NodeOverview } from "../services/chains";
import { containmentApi } from "../services/containment";

const REFRESH = 30_000;
/** Any working host runs something more often than this. */
const SILENT_AFTER_SECONDS = 300;
const BEHIND_AFTER_SECONDS = 120;

const sum = (values: number[]) => values.reduce((a, b) => a + b, 0);
const hourLabel = (iso: string) =>
  new Date(iso).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });

/**
 * Answers two questions, in order: is Sentinel watching, and has it found
 * anything. Every figure comes from this node. When one cannot be read the page
 * says so and shows nothing in its place.
 */
export function Dashboard() {
  const overview = useQuery({
    queryKey: ["node-overview"],
    queryFn: () => chainsApi.overview().then((r) => r.data),
    refetchInterval: REFRESH,
  });
  const containment = useQuery({
    queryKey: ["containment"],
    queryFn: () => containmentApi.list().then((r) => r.data),
    refetchInterval: REFRESH,
    retry: false,
  });
  const chains = useQuery({
    queryKey: ["chains"],
    queryFn: () => chainsApi.list().then((r) => r.data.chains),
    refetchInterval: REFRESH,
    retry: false,
  });

  const data = overview.data;
  const openChains = data && sum(Object.values(data.chains_by_severity));
  const alerts = data && sum(data.alerts_by_hour.map((h) => h.alerts));
  const contained = containment.data?.actions.filter(
    (a) => a.state !== "reverted",
  ).length;

  return (
    <div className="mx-auto max-w-5xl space-y-6">
      <h1 className="text-2xl font-bold text-white">Overview</h1>

      {overview.isLoading && (
        <p className="text-sm text-slate-400">Loading node status…</p>
      )}
      {overview.isError && (
        <Notice tone="bad">
          Node status could not be read, so this page cannot tell you whether
          the host is being watched.
        </Notice>
      )}
      {data && <Watching node={data} />}

      <div className="grid gap-4 sm:grid-cols-3">
        <Stat
          label="Attack chains, last 24 hours"
          value={openChains}
          to="/chains"
        />
        <Stat label="Alerts, last 24 hours" value={alerts} to="/alerts" />
        <Stat label="Contained now" value={contained} to="/containment" />
      </div>

      {data && !!alerts && <AlertsByHour hours={data.alerts_by_hour} />}

      {!!chains.data?.length && (
        <section aria-label="Latest attack chains" className="space-y-3">
          <h2 className="text-sm font-semibold text-slate-200">
            Latest attack chains
          </h2>
          <ul className="card divide-y divide-slate-700/50">
            {chains.data.slice(0, 5).map((c) => (
              <li key={c.chain_id}>
                <Link
                  to={`/chains/${c.chain_id}`}
                  className="flex flex-wrap items-center gap-3 px-5 py-3 text-sm hover:bg-slate-800/60"
                >
                  <span className={`badge-${c.severity}`}>{c.severity}</span>
                  <span className="text-slate-100">{c.title}</span>
                  <span className="ml-auto text-xs text-slate-400">
                    {new Date(c.last_seen).toLocaleString()}
                  </span>
                </Link>
              </li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

function Watching({ node }: { node: NodeOverview }) {
  if (!node.last_event_at || node.seconds_since_event === null)
    return (
      <Notice tone="bad">
        This host is not being watched. The sensor has never reported anything.
        Check that auditd is running with the Sentinel rules, or start the
        exec-tap sensor.
      </Notice>
    );
  if (node.seconds_since_event >= SILENT_AFTER_SECONDS)
    return (
      <Notice tone="bad">
        This host may not be watched. The sensor last reported{" "}
        {new Date(node.last_event_at).toLocaleString()}. Check the
        node-collector service and the audit log.
      </Notice>
    );
  const behind = node.detector_seconds_behind ?? 0;
  if (behind >= BEHIND_AFTER_SECONDS)
    return (
      <Notice tone="bad">
        New alerts are late. The detector is {Math.round(behind / 60)} minutes
        behind the sensor. Check the node-consumer service.
      </Notice>
    );
  return (
    <Notice tone="good">Watching this host. The sensor is reporting.</Notice>
  );
}

function Notice({
  tone,
  children,
}: {
  tone: "good" | "bad";
  children: ReactNode;
}) {
  return (
    <p
      role={tone === "bad" ? "alert" : "status"}
      className={`rounded-lg border p-4 text-sm ${
        tone === "bad"
          ? "border-red-500/40 bg-red-500/10 text-red-200"
          : "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
      }`}
    >
      {children}
    </p>
  );
}

function Stat({
  label,
  value,
  to,
}: {
  label: string;
  value: number | undefined;
  to?: string;
}) {
  const body = (
    <>
      <p className="text-3xl font-semibold text-white">
        {value ?? <span className="text-slate-500">unknown</span>}
      </p>
      <p className="mt-1 text-sm text-slate-400">{label}</p>
    </>
  );
  return to ? (
    <Link to={to} className="card block p-5 hover:bg-slate-800">
      {body}
    </Link>
  ) : (
    <div className="card p-5">{body}</div>
  );
}

function AlertsByHour({ hours }: { hours: NodeOverview["alerts_by_hour"] }) {
  return (
    <section aria-label="Alerts by hour" className="card p-5">
      <h2 className="text-sm font-semibold text-slate-200">Alerts by hour</h2>
      <div className="mt-3 h-44">
        <ResponsiveContainer width="100%" height="100%">
          <BarChart data={hours}>
            <XAxis
              dataKey="hour"
              tickFormatter={hourLabel}
              interval={5}
              stroke="#64748b"
              tickLine={false}
              fontSize={12}
            />
            <YAxis
              allowDecimals={false}
              width={28}
              stroke="#64748b"
              tickLine={false}
              axisLine={false}
              fontSize={12}
            />
            <Tooltip
              labelFormatter={(v) => hourLabel(String(v))}
              cursor={{ fill: "#1e293b" }}
              contentStyle={{
                background: "#0f172a",
                border: "1px solid #334155",
                borderRadius: 8,
              }}
            />
            <Bar
              dataKey="alerts"
              name="Alerts"
              fill="#22d3ee"
              radius={[4, 4, 0, 0]}
              maxBarSize={24}
            />
          </BarChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
}
