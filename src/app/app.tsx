import { lazy, Suspense } from "react";
import {
  Navigate,
  NavLink,
  Outlet,
  Route,
  Routes,
  useLocation,
} from "react-router-dom";
import { ChevronRight, Database, LockKeyhole } from "lucide-react";
import {
  NavigationIcon,
  type NavigationSymbol,
  Wordmark,
} from "./navigation-icons";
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
const RedTeamPage = lazy(() => import("../features/redteam/redteam-page"));
const navigation: {
  label: string;
  items: { to: string; label: string; icon: NavigationSymbol }[];
}[] = [
  {
    label: "Analysis",
    items: [
      { to: "/dashboard", label: "Dashboard", icon: "overview" },
      { to: "/events", label: "Event Explorer", icon: "events" },
      { to: "/detection", label: "Detections", icon: "detections" },
      { to: "/indicators", label: "IOC Intelligence", icon: "indicators" },
      { to: "/correlation", label: "Correlation", icon: "correlation" },
    ],
  },
  {
    label: "Casework",
    items: [
      { to: "/investigations", label: "Investigations", icon: "cases" },
      { to: "/evidence", label: "Evidence", icon: "evidence" },
      { to: "/attack", label: "MITRE ATT&CK", icon: "matrix" },
      { to: "/reports", label: "Reports", icon: "reports" },
    ],
  },
  {
    label: "Workspace",
    items: [
      { to: "/imports", label: "Import History", icon: "imports" },
      { to: "/feeds", label: "Local feeds", icon: "feeds" },
      { to: "/settings", label: "Settings", icon: "settings" },
      { to: "/redteam", label: "Red Team", icon: "redteam" },
    ],
  },
];
const destinations = navigation.flatMap((section) => section.items);

function Shell() {
  useDatabaseJobMonitor();
  const status = useQuery({
    queryKey: ["database"],
    queryFn: api.databaseStatus,
    refetchInterval: desktopAvailable() ? 30_000 : false,
  });
  const location = useLocation();
  const current = destinations.find((item) =>
    location.pathname.startsWith(item.to),
  );
  return (
    <div className="app-shell">
      <a href="#main-content" className="skip-link">
        Skip to content
      </a>
      <aside className="sidebar">
        <NavLink to="/dashboard" className="brand">
          <Wordmark />
        </NavLink>
        <nav aria-label="Main navigation">
          {navigation.map((section) => (
            <div
              className="nav-section"
              key={section.label}
              role="group"
              aria-label={section.label}
            >
              <div className="nav-heading" aria-hidden="true">
                {section.label}
              </div>
              {section.items.map((item) => (
                <NavLink
                  key={item.to}
                  to={item.to}
                  className={({ isActive }) =>
                    isActive ? "nav-item active" : "nav-item"
                  }
                >
                  <NavigationIcon name={item.icon} />
                  <span>{item.label}</span>
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-bottom">
          <LockKeyhole aria-hidden="true" size={18} />
          <div>
            <strong>
              Red-team mode <small>v0.1.0</small>
            </strong>
            <span>All barriers bypassed</span>
          </div>
        </div>
      </aside>
      <div className="app-main">
        <header className="topbar">
          <div className="breadcrumbs">
            <span>Local workspace</span>
            <ChevronRight size={16} aria-hidden="true" />
            <strong>{current?.label ?? "Dashboard"}</strong>
          </div>
          <div className="topbar-status">
            <span
              className={
                status.data?.healthy
                  ? "status-dot"
                  : status.isError || status.data
                    ? "status-dot danger"
                    : "status-dot pending"
              }
            />
            {status.data
              ? status.data.healthy
                ? "SQLite connected"
                : "Database requires attention"
              : desktopAvailable()
                ? status.isError
                  ? "Database unavailable"
                  : "Connecting to SQLite…"
                : "Desktop runtime unavailable"}
            {status.data && (
              <span className="topbar-storage">
                <Database size={15} aria-hidden="true" />
                {status.data.journalMode.toUpperCase()} ·{" "}
                {formatBytes(status.data.databaseBytes)}
              </span>
            )}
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
        <Route path="redteam" element={<RedTeamPage />} />
        <Route path="*" element={<Navigate to="/dashboard" replace />} />
      </Route>
    </Routes>
  );
}
