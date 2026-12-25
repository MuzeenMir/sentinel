import { lazy, Suspense } from "react";
import { Routes, Route, Navigate, Link } from "react-router-dom";
import { Layout } from "./components/Layout";
import { RequiresService } from "./components/RequiresService";
import { Login } from "./pages/Login";
import { useAuthStore } from "./store/authStore";
import { appConfig } from "./config/runtime";

const Dashboard = lazy(() =>
  import("./pages/Dashboard").then((m) => ({ default: m.Dashboard })),
);
const Threats = lazy(() =>
  import("./pages/Threats").then((m) => ({ default: m.Threats })),
);
const ThreatDetail = lazy(() =>
  import("./pages/ThreatDetail").then((m) => ({ default: m.ThreatDetail })),
);
const Compliance = lazy(() =>
  import("./pages/Compliance").then((m) => ({ default: m.Compliance })),
);
const Alerts = lazy(() =>
  import("./pages/Alerts").then((m) => ({ default: m.Alerts })),
);
const Containment = lazy(() =>
  import("./pages/Containment").then((m) => ({ default: m.Containment })),
);
const Copilot = lazy(() =>
  import("./pages/CopilotPage").then((m) => ({ default: m.CopilotPage })),
);
const Approvals = lazy(() =>
  import("./pages/Approvals").then((m) => ({ default: m.Approvals })),
);
const Chains = lazy(() =>
  import("./pages/Chains").then((m) => ({ default: m.Chains })),
);
const ChainDetail = lazy(() =>
  import("./pages/ChainDetail").then((m) => ({ default: m.ChainDetail })),
);
const Hardening = lazy(() =>
  import("./pages/Hardening").then((m) => ({ default: m.Hardening })),
);
const HidsEvents = lazy(() =>
  import("./pages/HidsEvents").then((m) => ({ default: m.HidsEvents })),
);
const Users = lazy(() =>
  import("./pages/Users").then((m) => ({ default: m.Users })),
);
const AuditLog = lazy(() =>
  import("./pages/AuditLog").then((m) => ({ default: m.AuditLog })),
);
const AuditorVerify = lazy(() =>
  import("./pages/AuditorVerifyPage").then((m) => ({
    default: m.AuditorVerifyPage,
  })),
);
const Tenants = lazy(() =>
  import("./pages/Tenants").then((m) => ({ default: m.Tenants })),
);
const MfaSetup = lazy(() =>
  import("./pages/MfaSetup").then((m) => ({ default: m.MfaSetup })),
);
const SiemConfig = lazy(() =>
  import("./pages/SiemConfig").then((m) => ({ default: m.SiemConfig })),
);
const Settings = lazy(() =>
  import("./pages/Settings").then((m) => ({ default: m.Settings })),
);

function App() {
  const { isAuthenticated } = useAuthStore();

  if (!isAuthenticated) {
    return (
      <Routes>
        <Route path="/login" element={<Login />} />
        <Route
          path="*"
          element={
            <div className="min-h-screen bg-slate-950 text-slate-100 flex items-center justify-center p-6">
              <div className="card max-w-md w-full p-6 space-y-4">
                <div>
                  <h1 className="text-xl font-semibold">
                    Authentication Required
                  </h1>
                  <p className="text-sm text-slate-400 mt-2">
                    Please sign in with your credentials to access the SENTINEL
                    dashboard.
                  </p>
                </div>
                <div className="flex justify-center">
                  <Link
                    to="/login"
                    className="inline-flex items-center justify-center px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium"
                  >
                    Sign in
                  </Link>
                </div>
                <p className="text-xs text-slate-500 text-center">
                  Need help? Contact {appConfig.supportEmail}.
                </p>
              </div>
            </div>
          }
        />
      </Routes>
    );
  }

  return (
    <Layout>
      <Suspense
        fallback={
          <div className="flex items-center justify-center h-64 text-slate-400">
            Loading…
          </div>
        }
      >
        <Routes>
          <Route path="/" element={<Dashboard />} />
          <Route
            path="/threats"
            element={
              <RequiresService service="data-collector" page="Threats">
                <Threats />
              </RequiresService>
            }
          />
          <Route
            path="/threats/:id"
            element={
              <RequiresService service="data-collector" page="Threats">
                <ThreatDetail />
              </RequiresService>
            }
          />
          <Route path="/alerts" element={<Alerts />} />
          <Route path="/chains" element={<Chains />} />
          <Route path="/chains/:id" element={<ChainDetail />} />
          <Route path="/containment" element={<Containment />} />
          <Route path="/copilot" element={<Copilot />} />
          <Route path="/approvals" element={<Approvals />} />
          {/* Removed page: it stored rules that no firewall was given. */}
          <Route
            path="/policies"
            element={<Navigate to="/containment" replace />}
          />
          <Route
            path="/compliance"
            element={
              <RequiresService service="compliance-engine" page="Compliance">
                <Compliance />
              </RequiresService>
            }
          />
          <Route
            path="/hardening"
            element={
              <RequiresService service="hardening-service" page="Hardening">
                <Hardening />
              </RequiresService>
            }
          />
          <Route
            path="/hids"
            element={
              <RequiresService service="hids-agent" page="HIDS">
                <HidsEvents />
              </RequiresService>
            }
          />
          <Route path="/users" element={<Users />} />
          <Route path="/audit" element={<AuditLog />} />
          <Route path="/audit-verify" element={<AuditorVerify />} />
          <Route path="/tenants" element={<Tenants />} />
          <Route path="/mfa-setup" element={<MfaSetup />} />
          <Route path="/siem" element={<SiemConfig />} />
          <Route path="/settings" element={<Settings />} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Routes>
      </Suspense>
    </Layout>
  );
}

export default App;
