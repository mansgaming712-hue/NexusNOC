import { useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { ApiError, get, onTenantLost, onUnauthorized, pinTenant, post, setCSRF } from "./lib/api";
import { match, navigate, usePath } from "./lib/router";
import { Session, useSession, worksInMSP, type SessionCtx } from "./lib/session";
import type { Me } from "./lib/types";
import { applyTheme, loadTheme, type Theme } from "./lib/theme";
import { getLang, setLang, t, useLang } from "./lib/i18n";
import { LangSwitch } from "./components/LangSwitch";
import { Wordmark } from "./components/Brand";
import { Icon, type IconName } from "./components/Icons";
import { Palette, type Command } from "./components/Palette";
import { TopologyPage } from "./pages/Topology";
import { RoutingPage } from "./pages/Routing";
import { SNMPDevices, SNMPDevice, SNMPInterface } from "./pages/SNMP";
import { PublicStatus } from "./pages/PublicStatus";
import { Landing } from "./pages/Landing";
import { Login, Setup } from "./pages/Auth";
import { OverviewPage, Wallboard } from "./pages/Overview";
import { MonitorDetail, MonitorsPage } from "./pages/Monitors";
import { MTRDetail, MTRPage } from "./pages/MTR";
import { IncidentDetail, IncidentsPage } from "./pages/Incidents";
import { ChannelsPage, MaintenancePage, RulesPage } from "./pages/Alerting";
import { EscalationsPage } from "./pages/Escalations";
import { TicketIntegrationsPage } from "./pages/Tickets";
import { ReportsPage } from "./pages/Reports";
import { CorrelationPage } from "./pages/Correlation";
import { DeviceLogsPage } from "./pages/DeviceLogs";
import { SSOPage } from "./pages/SSO";
import { MSPPage } from "./pages/MSP";
import { canSwitchTenants, TENANT_SWITCH_KEY, TenantBanner, TenantSwitch } from "./components/TenantSwitch";
import { FlowsPage } from "./pages/Flows";
import { AccountPage, AgentsPage, ApiPage, AuditPage, SitesPage, SystemPage, TenantsPage, TokensPage, UsersPage } from "./pages/Admin";

interface NavItem {
  path: string;
  label: string;
  icon: IconName;
  perm?: string;
  group: string;
}

const NAV: NavItem[] = [
  { path: "/overview", label: "Command center", icon: "overview", group: "Operate" },
  { path: "/wall", label: "NOC wallboard", icon: "wall", group: "Operate" },
  { path: "/incidents", label: "Incidents", icon: "incidents", group: "Operate" },
  { path: "/monitors", label: "Monitors", icon: "monitors", group: "Monitor" },
  { path: "/topology", label: "Network topology", icon: "topology", group: "Monitor" },
  { path: "/routing", label: "BGP intelligence", icon: "mtr", group: "Monitor" },
  { path: "/snmp", label: "SNMP devices", icon: "sites", group: "Monitor" },
  { path: "/logs", label: "Logs and traps", icon: "audit", group: "Monitor" },
  { path: "/flows", label: "Flows", icon: "flows", group: "Monitor" },
  { path: "/mtr", label: "Continuous MTR", icon: "mtr", group: "Monitor" },
  { path: "/reports", label: "SLA & ISP reports", icon: "reports", group: "Monitor" },
  { path: "/sites", label: "Sites", icon: "sites", group: "Monitor" },
  { path: "/rules", label: "Alert rules", icon: "rules", group: "Alerting" },
  { path: "/escalations", label: "Escalations & on-call", icon: "incidents", group: "Alerting" },
  { path: "/channels", label: "Notification channels", icon: "channels", group: "Alerting" },
  { path: "/maintenance", label: "Maintenance windows", icon: "maintenance", group: "Alerting" },
  { path: "/correlation", label: "Alert correlation", icon: "topology", group: "Alerting" },
  { path: "/integrations", label: "Ticket integrations", icon: "channels", group: "Alerting" },
  { path: "/users", label: "Users & roles", icon: "users", perm: "users:manage", group: "Administer" },
  { path: "/sso", label: "Single sign-on", icon: "account", perm: "sso:manage", group: "Administer" },
  { path: "/tokens", label: "API tokens", icon: "tokens", perm: "tokens:manage", group: "Administer" },
  { path: "/agents", label: "Probe agents", icon: "sites", perm: "tokens:manage", group: "Administer" },
  { path: "/audit", label: "Audit log", icon: "audit", perm: "audit:read", group: "Administer" },
  { path: "/msp", label: "Customers", icon: "tenants", perm: "msp:read", group: "Administer" },
  { path: "/tenants", label: "Tenants", icon: "tenants", perm: "tenants:manage", group: "Administer" },
  { path: "/system", label: "Platform health", icon: "system", group: "Administer" },
  { path: "/api", label: "API", icon: "api", group: "Administer" },
];

function Shell({ path, children, activeIncidents }: { path: string; children: ReactNode; activeIncidents: number }) {
  const s = useSession();
  const [menu, setMenu] = useState(false);
  useEffect(() => setMenu(false), [path]);
  const [palette, setPalette] = useState(false);
  const [theme, setTheme] = useState<Theme>(loadTheme());
  const lang = useLang();
  // The customer list belongs to an MSP tenant, so it shows only while the session works in one.
  const items = NAV.filter((n) => (!n.perm || s.can(n.perm)) && (n.path !== "/msp" || worksInMSP(s.me.tenant)));
  const groups = [...new Set(items.map((i) => i.group))];
  const commands: Command[] = useMemo(
    () => [
      ...items.map((n) => ({ id: "nav" + n.path, label: t(n.label), keywords: n.label, group: t("Go to"), icon: n.icon, run: () => navigate(n.path) })),
      { id: "new-monitor", label: t("Create monitor"), group: t("Action"), icon: "plus" as IconName, run: () => navigate("/monitors?new=1") },
      { id: "new-mtr", label: t("Start continuous MTR"), group: t("Action"), icon: "plus" as IconName, run: () => navigate("/mtr?new=1") },
      { id: "theme", label: t("Toggle light / dark theme"), group: t("Action"), icon: "moon" as IconName, run: () => cycleTheme() },
      { id: "lang", label: t("Switch language (English / Bahasa Indonesia)"), keywords: "language bahasa english indonesia", group: t("Action"), icon: "globe" as IconName, run: () => setLang(getLang() === "en" ? "id" : "en") },
      { id: "account", label: t("Account and two-factor authentication"), group: t("Go to"), icon: "account" as IconName, run: () => navigate("/account") },
      { id: "logout", label: t("Sign out"), group: t("Action"), icon: "logout" as IconName, run: () => void s.logout() },
    ],
    [s.me.user.id, lang],
  );
  function cycleTheme() {
    setTheme((t) => {
      const dark = t === "dark" || (t === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
      const next: Theme = dark ? "light" : "dark";
      applyTheme(next);
      return next;
    });
  }
  useEffect(() => {
    let seq = "";
    let seqTimer = 0;
    const k = (e: KeyboardEvent) => {
      const tag = (e.target as HTMLElement)?.tagName;
      const typing = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT";
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette((p) => !p);
        return;
      }
      if (typing || e.metaKey || e.ctrlKey || e.altKey) return;
      if (e.key === "/") {
        e.preventDefault();
        setPalette(true);
        return;
      }
      // "g" then a letter: g o overview, g m monitors, g t mtr, g i incidents, g w wallboard
      seq += e.key.toLowerCase();
      window.clearTimeout(seqTimer);
      seqTimer = window.setTimeout(() => (seq = ""), 800);
      const map: Record<string, string> = { go: "/overview", gm: "/monitors", gt: "/mtr", gi: "/incidents", gw: "/wall", gr: "/reports" };
      if (map[seq]) {
        navigate(map[seq]);
        seq = "";
      }
    };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, []);
  const dark = theme === "dark" || (theme === "system" && typeof window !== "undefined" && window.matchMedia("(prefers-color-scheme: dark)").matches);
  const current = items.find((n) => path === n.path || path.startsWith(n.path + "/") || path.startsWith(n.path + "?"));
  return (
    <div className="shell">
      <a className="skip-content" href="#content" onClick={e => {e.preventDefault(); document.getElementById("content")?.focus();}}>{t("Skip to content")}</a>
      {s.me.demo && (
        <div className="demo-bar" role="status">
          <span className="tag">DEMO</span> {t("Demo mode: the data comes from a built-in lab on this machine, not from a real network.")}
        </div>
      )}
      <TenantBanner />
      <aside className="sidebar" data-open={menu} aria-label={t("Main navigation")}>
        <div className="brand-row">
          <a href="#/overview" aria-label="NocTower home">
            <Wordmark />
          </a>
          <button className="menu-toggle btn" aria-expanded={menu} aria-controls="main-navigation" onClick={() => setMenu(!menu)}>{t("Menu")}</button>
        </div>
        <nav className="nav" id="main-navigation" aria-label={t("Workspace")}>
          {groups.map((g) => (
            <div key={g} role="group" aria-label={t(g)}>
              <div className="nav-group">{t(g)}</div>
              {items
                .filter((i) => i.group === g)
                .map((n) => (
                  <a key={n.path} href={"#" + n.path} aria-current={current?.path === n.path ? "page" : undefined}>
                    <Icon name={n.icon} />
                    {t(n.label)}
                    {n.path === "/incidents" && activeIncidents > 0 && <span className="count">{activeIncidents}</span>}
                  </a>
                ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-foot">
          <div className="small ellipsis" title={s.me.tenant.name}>
            <b>{s.me.tenant.name}</b>
          </div>
          <div className="small faint ellipsis">
            {s.me.user.email} · {t(s.me.user.role.replace("_", " "))}
          </div>
          <div className="row">
            <a className="btn sm ghost" href="#/account">
              <Icon name="account" /> {t("Account")}
            </a>
            <button className="btn sm ghost" onClick={() => void s.logout()}>
              <Icon name="logout" /> {t("Sign out")}
            </button>
          </div>
          <div className="small faint">v{s.me.version}</div>
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          <div className="crumbs ellipsis">{current ? t(current.label) : "NocTower"}</div>
          <div className="spacer" />
          <button className="search-btn" onClick={() => setPalette(true)} aria-label={t("Search and commands")}>
            <Icon name="search" />
            <span className="label">{t("Search or jump to…")}</span>
            <kbd>Ctrl K</kbd>
          </button>
          <TenantSwitch />
          <LangSwitch />
          <button className="btn ghost sm" onClick={cycleTheme} aria-label={dark ? t("Switch to light theme") : t("Switch to dark theme")} title={t("Toggle theme")}>
            <Icon name={dark ? "sun" : "moon"} />
          </button>
        </header>
        <main className="page" id="content" tabIndex={-1}>
          {children}
        </main>
      </div>
      {palette && <Palette commands={commands} onClose={() => setPalette(false)} />}
    </div>
  );
}


function Routes({ path }: { path: string }) {
  const p = path.split("?")[0];
  let m;
  if (p === "/overview") return <OverviewPage />;
  if (p === "/monitors") return <MonitorsPage path={path} />;
  if ((m = match("/monitors/:id", p))) return <MonitorDetail id={Number(m.id)} />;
  if (p === "/topology") return <TopologyPage />;
  if (p === "/routing") return <RoutingPage />;
  if (p === "/snmp") return <SNMPDevices />;
  if (p === "/logs") return <DeviceLogsPage />;
  if (p === "/flows") return <FlowsPage />;
  if ((m = match("/snmp/:id/interfaces/:index", p))) return <SNMPInterface key={p} id={Number(m.id)} index={Number(m.index)} />;
  if ((m = match("/snmp/:id", p))) return <SNMPDevice key={p} id={Number(m.id)} />;
  if (p === "/mtr") return <MTRPage path={path} />;
  if ((m = match("/mtr/:id", p))) return <MTRDetail id={Number(m.id)} />;
  if (p === "/incidents") return <IncidentsPage />;
  if ((m = match("/incidents/:id", p))) return <IncidentDetail id={Number(m.id)} />;
  if (p === "/rules") return <RulesPage />;
  if (p === "/escalations") return <EscalationsPage />;
  if (p === "/channels") return <ChannelsPage />;
  if (p === "/maintenance") return <MaintenancePage />;
  if (p === "/correlation") return <CorrelationPage />;
  if (p === "/integrations") return <TicketIntegrationsPage />;
  if (p === "/reports") return <ReportsPage path={path} />;
  if (p === "/sites") return <SitesPage />;
  if (p === "/users") return <UsersPage />;
  if (p === "/sso") return <SSOPage />;
  if (p === "/tokens") return <TokensPage />;
  if (p === "/agents") return <AgentsPage />;
  if (p === "/audit") return <AuditPage />;
  if (p === "/msp") return <MSPPage />;
  if (p === "/tenants") return <TenantsPage />;
  if (p === "/system") return <SystemPage />;
  if (p === "/api") return <ApiPage />;
  if (p === "/account") return <AccountPage />;
  return (
    <div className="empty">
      <h3>{t("Page not found")}</h3>
      <p>{t("There is no page at {path}.", { path: p })}</p>
      <a className="btn" href="#/overview">
        {t("Go to the command center")}
      </a>
    </div>
  );
}

type Boot = { state: "loading" } | { state: "anon"; setupNeeded: boolean; demo: boolean } | { state: "mfa"; demo: boolean } | { state: "ok"; me: Me } | { state: "error"; error: string };

export function App() {
  useLang();
  const path = usePath();
  const shared = /^\/status\/([A-Za-z0-9_-]{32})$/.exec(path);
  if (shared) return <PublicStatus key={shared[1]} shareKey={shared[1]} />;
  return <SessionApp path={path} />;
}

function SessionApp({ path }: { path: string }) {
  const [boot, setBoot] = useState<Boot>({ state: "loading" });
  const [active, setActive] = useState(0);

  const refresh = useCallback(async () => {
    try {
      const me = await get<Me | { mfa_pending: true; csrf: string; demo: boolean }>("/api/v1/auth/me");
      setCSRF(me.csrf);
      pinTenant(!me.mfa_pending && "user" in me && canSwitchTenants(me.user.role) ? me.tenant.id : 0);
      setBoot(me.mfa_pending ? { state: "mfa", demo: me.demo } : { state: "ok", me });
    } catch (e) {
      pinTenant(0);
      if (e instanceof ApiError && (e.status === 401 || e.status === 403)) {
        try {
          const s = await get<{ needed: boolean; demo: boolean }>("/api/v1/setup");
          setBoot({ state: "anon", setupNeeded: s.needed, demo: s.demo });
        } catch (e2) {
          setBoot({ state: "error", error: (e2 as Error).message });
        }
      } else setBoot({ state: "error", error: (e as Error).message });
    }
  }, []);

  useEffect(() => {
    void refresh();
    const off = onUnauthorized(() => void refresh());
    // The session's tenant changed under this tab (another tab switched, or the server ended the switch): reload so
    // the page, its banner and its live stream all show where the session now works.
    const offLost = onTenantLost(() => window.location.reload());
    const onStorage = (e: StorageEvent) => {
      if (e.key === TENANT_SWITCH_KEY) window.location.reload();
    };
    window.addEventListener("storage", onStorage);
    return () => {
      off();
      offLost();
      window.removeEventListener("storage", onStorage);
    };
  }, [refresh]);

  const ctx: SessionCtx | null = useMemo(() => {
    if (boot.state !== "ok") return null;
    const perms = new Set(boot.me.permissions);
    return {
      me: boot.me,
      can: (p) => perms.has(p),
      refresh,
      logout: async () => {
        try {
          await post("/api/v1/auth/logout");
        } finally {
          setCSRF("");
          navigate("/");
          await refresh();
        }
      },
    };
  }, [boot, refresh]);

  useEffect(() => {
    if (boot.state !== "ok") return;
    let alive = true;
    const load = () =>
      get<unknown[]>("/api/v1/incidents?status=active&limit=200")
        .then((l) => alive && setActive(l.length))
        .catch(() => undefined);
    load();
    const t = window.setInterval(load, 15000);
    return () => {
      alive = false;
      window.clearInterval(t);
    };
  }, [boot.state]);

  if (boot.state === "loading") return <div className="empty">{t("Loading NocTower…")}</div>;
  if (boot.state === "error")
    return (
      <div className="empty" role="alert">
        <h3>{t("NocTower is not reachable")}</h3>
        <p>{boot.error}</p>
        <button className="btn" onClick={() => void refresh()}>
          {t("Try again")}
        </button>
      </div>
    );
  if (boot.state === "anon" || boot.state === "mfa") {
    if (boot.state === "anon" && boot.setupNeeded) return <Setup onDone={refresh} />;
    if (path === "/" && boot.state === "anon") return <Landing demo={boot.demo} />;
    return <Login onDone={refresh} mfaPending={boot.state === "mfa"} demo={boot.demo} />;
  }
  if (path === "/" || path === "/login") {
    navigate("/overview");
    return null;
  }
  return (
    <Session.Provider value={ctx}>
      {path === "/wall" ? (
        <Wallboard />
      ) : (
        <Shell path={path} activeIncidents={active}>
          <Routes path={path} />
        </Shell>
      )}
    </Session.Provider>
  );
}
