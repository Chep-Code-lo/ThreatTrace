import { lazy, Suspense } from "react";
import {
  Navigate,
  NavLink,
  Outlet,
  Route,
  Routes,
  useLocation,
} from "react-router-dom";
import {
  Activity,
  ArrowUpRight,
  Database,
  FileInput,
  LayoutDashboard,
  Search,
  Settings,
  Shield,
  ShieldCheck,
  ScanSearch,
  Fingerprint,
  Network,
  FolderSearch,
  FileLock2,
  Grid3X3,
  Rss,
  FileText,
} from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { api, desktopAvailable } from "../services/ipc";
import { formatBytes } from "../lib/utils";
import { LoadingState } from "../components/states";
import { ImportCoordinator } from "./import-coordinator";
import { useDatabaseJobMonitor } from "../hooks/use-database-job";
const DashboardPage = lazy(
  () => import("../features/dashboard/dashboard-page"),
);
const EventsPage = lazy(() => import("../features/events/events-page"));
const ImportsPage = lazy(() => import("../features/imports/imports-page"));
const DetectionPage = lazy(
  () => import("../features/detection/detection-page"),
);
const IndicatorsPage = lazy(
  () => import("../features/indicators/indicators-page"),
);
const CorrelationPage = lazy(
  () => import("../features/correlation/correlation-page"),
);
const CasesPage = lazy(() => import("../features/investigations/cases-page"));
const EvidencePage = lazy(() => import("../features/evidence/evidence-page"));
const AttackPage = lazy(() => import("../features/attack/attack-page"));
const FeedsPage = lazy(() => import("../features/feeds/feeds-page"));
const ReportsPage = lazy(() => import("../features/reports/reports-page"));
const SettingsPage = lazy(() => import("../features/settings/settings-page"));
const navigation = [
  { to: "/dashboard", label: "Dashboard", icon: LayoutDashboard },
  { to: "/events", label: "Event Explorer", icon: Search },
  { to: "/detection", label: "Detections", icon: ScanSearch },
  { to: "/indicators", label: "IOC Intelligence", icon: Fingerprint },
  { to: "/correlation", label: "Correlation", icon: Network },
  { to: "/investigations", label: "Investigations", icon: FolderSearch },
  { to: "/evidence", label: "Evidence", icon: FileLock2 },
  { to: "/attack", label: "MITRE ATT&CK", icon: Grid3X3 },
  { to: "/feeds", label: "Local feeds", icon: Rss },
  { to: "/reports", label: "Reports", icon: FileText },
  { to: "/imports", label: "Import History", icon: FileInput },
  { to: "/settings", label: "Settings", icon: Settings },
];
function Shell() {
  useDatabaseJobMonitor();
  const status = useQuery({
    queryKey: ["database"],
    queryFn: api.databaseStatus,
    refetchInterval: desktopAvailable() ? 30_000 : false,
  });
  const location = useLocation();
  const current = navigation.find((item) =>
    location.pathname.startsWith(item.to),
  );
  return (
    <div className="app-shell">
      <a href="#main-content" className="skip-link">
        Skip to content
      </a>
      <aside className="sidebar">
        <NavLink to="/dashboard" className="brand">
          <div className="brand-symbol">
            <Shield size={25} />
          </div>
          <div>
            <strong>ThreatTrace</strong>
            <span>SECURITY INVESTIGATION</span>
          </div>
        </NavLink>
        <div className="workspace-label">
          LOCAL WORKSPACE <span>01</span>
        </div>
        <nav aria-label="Main navigation">
          {navigation.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              className={({ isActive }) =>
                isActive ? "nav-item active" : "nav-item"
              }
            >
              <item.icon size={18} />
              <span>{item.label}</span>
              {item.to === "/imports" && (
                <ArrowUpRight size={13} className="nav-trailing" />
              )}
            </NavLink>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <div className="local-card">
            <ShieldCheck size={18} />
            <div>
              <strong>Offline by design</strong>
              <p>Your data stays on this device.</p>
            </div>
          </div>
          <div className="sidebar-version">
            <span>ThreatTrace</span>
            <span>v0.1.0</span>
          </div>
        </div>
      </aside>
      <div className="app-main">
        <header className="topbar">
          <div className="breadcrumbs">
            <span>Workspace</span>
            <span>/</span>
            <strong>{current?.label ?? "Dashboard"}</strong>
          </div>
          <div className="topbar-status">
            <span className="status-dot" />
            <span>Local analysis</span>
            <span className="topbar-divider" />
            <ShieldCheck size={15} />
            <span>No external connections</span>
          </div>
        </header>
        {!desktopAvailable() && (
          <div className="desktop-banner" role="status">
            Desktop runtime required for local data. Start with{" "}
            <code>npm run tauri dev</code>.
          </div>
        )}
        <main id="main-content">
          <Suspense fallback={<LoadingState label="Opening workspace…" />}>
            <Outlet />
          </Suspense>
        </main>
        <footer className="statusbar">
          <span>
            <Database size={13} />
            {status.data
              ? status.data.healthy
                ? "SQLite connected"
                : "Database requires attention"
              : desktopAvailable()
                ? status.isError
                  ? "Database unavailable"
                  : "Connecting to SQLite…"
                : "Desktop runtime unavailable"}
          </span>
          <span>
            <Activity size={13} />
            {status.data
              ? `${status.data.journalMode.toUpperCase()} · ${formatBytes(status.data.databaseBytes)}`
              : "Offline workspace"}
            <span className="statusbar-version">ThreatTrace 0.1.0</span>
          </span>
        </footer>
      </div>
      <ImportCoordinator />
    </div>
  );
}
export function App() {
  return (
    <Routes>
      <Route element={<Shell />}>
        <Route index element={<Navigate to="/dashboard" replace />} />
        <Route path="dashboard" element={<DashboardPage />} />
        <Route path="events" element={<EventsPage />} />
        <Route path="detection" element={<DetectionPage />} />
        <Route path="indicators" element={<IndicatorsPage />} />
        <Route path="correlation" element={<CorrelationPage />} />
        <Route path="investigations" element={<CasesPage />} />
        <Route path="evidence" element={<EvidencePage />} />
        <Route path="attack" element={<AttackPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route path="feeds" element={<FeedsPage />} />
        <Route path="imports" element={<ImportsPage />} />
        <Route path="settings" element={<SettingsPage />} />
        <Route path="*" element={<Navigate to="/dashboard" replace />} />
      </Route>
    </Routes>
  );
}
