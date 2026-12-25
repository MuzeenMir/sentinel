import { type ReactNode } from "react";
import { Link } from "react-router-dom";
import {
  useOptionalServices,
  type OptionalService,
} from "../services/nodeServices";

/** Says so when the service behind a page does not exist here. */
export function RequiresService({
  service,
  page,
  children,
}: {
  service: OptionalService;
  page: string;
  children: ReactNode;
}) {
  const { isLoading, isMissing } = useOptionalServices();
  if (isLoading) return <p className="text-sm text-slate-400">Loading…</p>;
  if (!isMissing(service)) return children;
  return (
    <div className="mx-auto max-w-2xl space-y-3">
      <h1 className="text-2xl font-bold text-white">{page}</h1>
      <div className="card space-y-3 p-6 text-sm text-slate-300">
        <p>
          This page needs the{" "}
          <span className="font-mono text-[13px]">{service}</span> service,
          which is not part of this installation. There is nothing to show here.
        </p>
        <p className="text-slate-400">
          What Sentinel finds on this host is under{" "}
          <Link to="/alerts" className="text-cyan-300 underline">
            Alerts
          </Link>{" "}
          and{" "}
          <Link to="/chains" className="text-cyan-300 underline">
            Attack Chains
          </Link>
          .
        </p>
      </div>
    </div>
  );
}
