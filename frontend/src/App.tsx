import { lazy, Suspense, useState } from "react";
import { Link, NavLink, Route, Routes, useLocation } from "react-router-dom";
import {
  Activity,
  Boxes,
  BrainCircuit,
  ChartNoAxesCombined,
  Crosshair,
  LayoutDashboard,
  Menu,
  Network,
  Settings2,
  FileUp,
  Shield,
  ShieldAlert,
  Workflow,
  X,
} from "lucide-react";
import { type Health, useApi } from "./api";
import { Predictions, PredictionDetails } from "./pages/Predictions";
import { Alerts, Incidents, Investigation } from "./pages/Records";
import { Drift } from "./pages/Drift";
import { ThreatIntelligence } from "./pages/ThreatIntelligence";
import { Explainability, SecurityTools, Settings } from "./pages/Support";
import { State } from "./components";

const Overview = lazy(async () => ({
  default: (await import("./pages/Overview")).Overview,
}));

const TrafficAnalysis = lazy(async () => ({
  default: (await import("./pages/NetworkInputs")).NetworkInputs,
}));

const navigation = [
  {
    label: "Operations",
    items: [
      { to: "/", name: "Dashboard", icon: LayoutDashboard },
      { to: "/predictions", name: "Predictions", icon: Crosshair },
      {
        to: "/traffic-analysis",
        name: "Network Traffic Analysis",
        icon: FileUp,
      },
      { to: "/alerts", name: "Security Alerts", icon: ShieldAlert },
      { to: "/incidents", name: "Incidents", icon: Network },
      { to: "/investigation", name: "Investigation Center", icon: Workflow },
    ],
  },
  {
    label: "Intelligence",
    items: [
      { to: "/explainability", name: "Explainable AI", icon: BrainCircuit },
      { to: "/drift", name: "Model Drift", icon: ChartNoAxesCombined },
      {
        to: "/threat-intelligence",
        name: "Threat Intelligence",
        icon: ShieldAlert,
      },
      { to: "/tools", name: "Security Tools", icon: Boxes },
    ],
  },
  {
    label: "System",
    items: [{ to: "/settings", name: "Settings", icon: Settings2 }],
  },
];

export function App() {
  const [menuOpen, setMenuOpen] = useState(false);
  const health = useApi<Health>("/health");
  const { pathname } = useLocation();
  const current = navigation
    .flatMap((group) => group.items)
    .find((item) =>
      item.to === "/" ? pathname === "/" : pathname.startsWith(item.to),
    );
  const healthLabel = health.isPending
    ? "Checking connection"
    : health.error
      ? "API unreachable"
      : health.data?.database.connected
        ? "API connected"
        : "Database unavailable";

  return (
    <div className="shell">
      <a href="#main-content" className="skip-link">
        Skip to content
      </a>
      <aside
        className={`sidebar ${menuOpen ? "sidebar-open" : ""}`}
        id="site-navigation"
      >
        <Link to="/" className="brand" onClick={() => setMenuOpen(false)}>
          <span className="brand-icon">
            <Shield size={23} strokeWidth={2} />
          </span>
          <div>
            <strong>CyberSentinel</strong>
            <span>AI Security Operations</span>
          </div>
        </Link>
        <nav aria-label="Main navigation">
          {navigation.map(({ label, items }) => (
            <div className="nav-group" key={label}>
              <p>{label}</p>
              {items.map(({ to, name, icon: Icon }) => (
                <NavLink
                  key={to}
                  to={to}
                  end={to === "/"}
                  onClick={() => setMenuOpen(false)}
                >
                  <Icon size={18} aria-hidden="true" />
                  {name}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-foot">
          <Activity size={17} aria-hidden="true" />
          <span>Monitoring console</span>
        </div>
      </aside>
      <div className="main-shell">
        <header className="topbar">
          <button
            type="button"
            className="menu-toggle"
            aria-expanded={menuOpen}
            aria-controls="site-navigation"
            aria-label={menuOpen ? "Close navigation" : "Open navigation"}
            onClick={() => setMenuOpen(!menuOpen)}
          >
            {menuOpen ? <X size={21} /> : <Menu size={21} />}
          </button>
          <span className="breadcrumb">
            Security operations <span aria-hidden="true">/</span>{" "}
            <strong>{current?.name ?? "Page"}</strong>
          </span>
          <span
            className={`connection ${health.data?.database.connected ? "connection-ok" : ""}`}
            role="status"
          >
            <i />
            {healthLabel}
          </span>
        </header>
        <main id="main-content" tabIndex={-1}>
          <Routes>
            <Route
              path="/"
              element={
                <Suspense
                  fallback={
                    <State kind="loading" message="Loading dashboard…" />
                  }
                >
                  <Overview />
                </Suspense>
              }
            />
            <Route path="/predictions" element={<Predictions />} />
            <Route path="/predictions/:id" element={<PredictionDetails />} />
            <Route
              path="/traffic-analysis/*"
              element={
                <Suspense
                  fallback={
                    <State
                      kind="loading"
                      message="Loading network traffic analysis…"
                    />
                  }
                >
                  <TrafficAnalysis />
                </Suspense>
              }
            />
            <Route path="/alerts" element={<Alerts />} />
            <Route path="/alerts/:id" element={<Alerts />} />
            <Route path="/incidents" element={<Incidents />} />
            <Route path="/incidents/:id" element={<Incidents />} />
            <Route path="/investigation" element={<Investigation />} />
            <Route path="/explainability" element={<Explainability />} />
            <Route path="/drift" element={<Drift />} />
            <Route
              path="/threat-intelligence"
              element={<ThreatIntelligence />}
            />
            <Route path="/tools" element={<SecurityTools />} />
            <Route path="/settings" element={<Settings />} />
            <Route
              path="*"
              element={
                <State
                  kind="unavailable"
                  message="This page is unavailable. Use the navigation to continue."
                />
              }
            />
          </Routes>
        </main>
      </div>
    </div>
  );
}
