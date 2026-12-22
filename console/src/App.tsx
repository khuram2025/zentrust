import { useEffect, useRef, useState } from "react";
import { api, ApiError, can, Me } from "./api";
import { Icon, Mark } from "./icons";
import { followLinks, navigate, useLocation } from "./nav";
import { Density, useDensity } from "./ui";
import { LiveIndicator, startLive, stopLive } from "./live";
import Login from "./pages/Login";
import Onboarding from "./pages/Onboarding";
import Overview from "./pages/Overview";
import Networks from "./pages/Networks";
import Users from "./pages/Users";
import MyDevices from "./pages/MyDevices";
import MyAccess from "./pages/MyAccess";
import Account from "./pages/Account";
import { RoutesPage } from "./pages/Routes";
import { DevicesSection, Monitor, Policy, System } from "./pages/Sections";

type PageId = "overview" | "networks" | "devices" | "users" | "policy" | "routing" | "monitor" | "system" | "mine" | "access" | "account";
type Item = { id: PageId; path: string; label: string; icon: string };

// The main menu: exactly these, in this order. Every one needs an administrative role.
const MAIN: Item[] = [
  { id: "overview", path: "/overview", label: "Overview", icon: "overview" },
  { id: "networks", path: "/networks", label: "Networks", icon: "networks" },
  { id: "devices", path: "/devices", label: "Devices", icon: "devices" },
  { id: "users", path: "/users", label: "Users", icon: "users" },
  { id: "policy", path: "/policy", label: "Policy", icon: "rules" },
  { id: "routing", path: "/routing", label: "Routing", icon: "routing" },
  { id: "monitor", path: "/monitor", label: "Monitor", icon: "audit" },
  { id: "system", path: "/system", label: "System", icon: "settings" },
];
// One's own things, for everyone: in the account menu at the foot of the rail.
const PERSONAL: Item[] = [
  { id: "mine", path: "/my-devices", label: "My devices", icon: "mine" },
  { id: "access", path: "/request-access", label: "Request access", icon: "access" },
  { id: "account", path: "/account", label: "Sign-in and passkeys", icon: "account" },
];

/** Adds `query` to `path`, keeping what `path` already carries. */
function withQuery(path: string, query: URLSearchParams) {
  const [base, own = ""] = path.split("?");
  const next = new URLSearchParams(own);
  query.forEach((v, k) => { if (!next.has(k)) next.set(k, v); });
  return base + (next.size ? "?" + next : "");
}
const to = (path: string) => (q: URLSearchParams) => withQuery(path, q);

// Every earlier address: bookmarks and links keep working, with their query string.
export const MOVED: Partial<Record<string, (q: URLSearchParams) => string>> = {
  // before the eight-item menu
  "/firewall-rules": to("/policy"),
  "/health-checks": to("/policy?tab=health"),
  "/access-requests": to("/policy?tab=requests"),
  "/pending-changes": to("/policy?tab=changes"),
  "/activity": to("/monitor?tab=activity"),
  "/topology": to("/monitor?tab=connections"),
  "/setup-keys": to("/devices?tab=keys"),
  "/api-tokens": to("/system?tab=tokens"),
  "/network-lock": to("/system?tab=lock"),
  "/settings": (q) => {
    // the settings tabs are System tabs now, except the routing table, which has its own page
    const tab = q.get("tab") || "general";
    const rest = new URLSearchParams(q);
    rest.delete("tab");
    return tab === "routing" ? withQuery("/routing", rest) : withQuery("/system?tab=" + encodeURIComponent(tab), rest);
  },
  // retired and renamed before that
  "/security-assistant": to("/overview"),
  "/simulator": to("/policy"),
  "/firewall": to("/policy?tab=reach"),
  "/access-rules": to("/policy"),
  "/device-health": to("/policy?tab=health"),
  "/audit-trail": to("/monitor?tab=activity"),
  "/client-updates": to("/devices?tab=updates"),
  "/recovery": (q) => {
    // one device opens on its Health tab; otherwise the devices that need attention
    const device = q.get("device");
    const rest = new URLSearchParams(q);
    rest.delete("device");
    return withQuery(device ? "/devices?" + new URLSearchParams({ device, tab: "health" }) : "/devices?attention=1", rest);
  },
};

// Tabs that became part of another tab, by page.
const TABS: Partial<Record<string, Record<string, string>>> = {
  "/monitor": { topology: "/monitor?tab=connections", paths: "/monitor?tab=connections" },
  "/system": { status: "/system", controller: "/system?section=controller", interfaces: "/system?section=interfaces" },
};

/** Where an earlier address leads now; nothing for a current one. */
function movedTo(path: string, q: URLSearchParams): string | undefined {
  const page = MOVED[path];
  if (page) return page(q);
  const next = TABS[path]?.[q.get("tab") ?? ""];
  if (!next) return undefined;
  const rest = new URLSearchParams(q);
  rest.delete("tab");
  return withQuery(next, rest);
}

const WIDE = "zt-nav-wide";

/** Two letters for the corner picture: "Sara Khan" is SK, "admin" is A. */
function initials(name: string): string {
  const w = name.split(/[\s._-]+/).filter(Boolean);
  return ((w[0]?.[0] ?? "?") + (w.length > 1 ? w[w.length - 1][0] : "")).toUpperCase();
}

export default function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  // failed session checks in a row that were not a 401; the session stays as it was
  const [failures, setFailures] = useState(0);
  // the row density applies from the first screen on, sign-in included
  const density = useDensity();

  const refresh = () =>
    api
      .get<Me>("/me")
      .then((m) => {
        setMe(m);
        setFailures(0);
      })
      .catch((e) => {
        // Only the controller saying "not signed in" ends the session. A restart,
        // a proxy error or a dropped connection is retried instead.
        if (e instanceof ApiError && e.status === 401) {
          setMe(null);
          setFailures(0);
        } else setFailures((n) => n + 1);
      });

  useEffect(() => {
    refresh();
  }, []);

  useEffect(() => {
    if (!failures) return;
    const timer = window.setTimeout(refresh, Math.min(30, 3 * failures) * 1000);
    return () => window.clearTimeout(timer);
  }, [failures]);

  if (me === undefined)
    return (
      <div className="center">
        {failures ? (
          <div className="note warn" role="status">
            Controller unreachable, retrying… <button className="ghost" onClick={refresh}>Retry now</button>
          </div>
        ) : (
          "Loading…"
        )}
      </div>
    );
  if (me === null) return <Login onSignedIn={setMe} />;
  // a second factor is needed when the console requires one, and always for
  // a user who has an authenticator
  const needsMfa = !me.mfa_ok && (me.mfa_required || me.totp_enabled);
  if (needsMfa || me.password_reset) return <Onboarding me={me} onDone={setMe} />;

  const logout = async () => {
    stopLive();
    await api.post("/logout").catch(() => {});
    window.history.replaceState(null, "", "/");
    setMe(null);
  };
  return <Console me={me} logout={logout} density={density} />;
}

/** The signed-in person's menu at the foot of the rail: their own pages, row density and sign-out. */
function AccountMenu({ me, items, page, wide, density, logout }: {
  me: Me; items: Item[]; page: PageId | null; wide: boolean; density: [Density, (d: Density) => void]; logout: () => void;
}) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const { pathname } = useLocation();
  useEffect(() => setOpen(false), [pathname]);
  useEffect(() => {
    if (!open) return;
    const away = (e: Event) => { if (!box.current?.contains(e.target as Node)) setOpen(false); };
    const key = (e: KeyboardEvent) => { if (e.key === "Escape") { setOpen(false); button.current?.focus(); } };
    document.addEventListener("mousedown", away);
    document.addEventListener("focusin", away);
    document.addEventListener("keydown", key);
    return () => {
      document.removeEventListener("mousedown", away);
      document.removeEventListener("focusin", away);
      document.removeEventListener("keydown", key);
    };
  }, [open]);
  const name = me.display_name || me.username;
  const [rows, setRows] = density;
  return (
    <div className="account" ref={box}>
      {open && (
        <div className="account-menu" id="account-menu" aria-label="Account">
          <div className="account-who">{name}<small>{me.role?.replace("_", " ") ?? "user"}</small></div>
          {items.map((p) => (
            <a key={p.id} href={p.path} className={`nav${page === p.id ? " on" : ""}`} aria-current={page === p.id ? "page" : undefined}>
              <Icon name={p.icon} /><span>{p.label}</span>
            </a>
          ))}
          <div className="density" role="group" aria-label="Row density">
            <span>Density</span>
            {(["compact", "comfortable"] as Density[]).map((d) => (
              <button key={d} type="button" className="ghost" aria-pressed={rows === d} onClick={() => setRows(d)}>
                {d === "compact" ? "Compact" : "Comfortable"}
              </button>
            ))}
          </div>
          <button type="button" className="ghost sign-out" onClick={logout}>Sign out</button>
        </div>
      )}
      <button ref={button} type="button" className="account-button" aria-expanded={open} aria-controls="account-menu"
        aria-label={"Account menu for " + name} title={wide ? undefined : name} onClick={() => setOpen(!open)}>
        <span className="avatar" aria-hidden="true">{initials(name)}</span>
        <span className="account-name">{name}<small>{me.role?.replace("_", " ") ?? "user"}</small></span>
      </button>
    </div>
  );
}

function Console({ me, logout, density }: { me: Me; logout: () => void; density: [Density, (d: Density) => void] }) {
  const [wide, setWide] = useState(() => localStorage.getItem(WIDE) !== "0");
  const [menu, setMenu] = useState(false);
  const { pathname: path, params } = useLocation();
  const moved = movedTo(path.replace(/\/+$/, ""), params);
  // the same rule as before: an administrative role sees the console's pages, everyone sees their own
  const admin = !!me.role;
  const visible = admin ? [...MAIN, ...PERSONAL] : PERSONAL;
  // Match only routes available to this session, including on direct entry.
  const active = visible.find((p) => p.path === path.replace(/\/+$/, "")) ?? visible[0];
  // nothing renders for an old address while it moves to the new one
  const page = moved ? null : active.id;
  // with no console pages to show, a person's own pages are the menu
  const rail = admin ? MAIN : PERSONAL;
  const own = admin ? PERSONAL : [];

  // Every link to a console page, not only the rail, opens without reloading the console.
  useEffect(() => followLinks((p) => p === "/" || p in MOVED || [...MAIN, ...PERSONAL].some((x) => x.path === p)), []);
  useEffect(() => setMenu(false), [path]);
  // one live update stream for the pages that show live state; closed at sign-out
  useEffect(() => { if (!admin) return; startLive(); return stopLive; }, [admin]);

  useEffect(() => {
    // An old address goes to its new home, without adding a Back step.
    if (moved) return navigate(moved, true);
    // Normalize the root, unknown paths and unavailable pages without adding a Back step.
    if (path !== active.path) navigate(active.path, true);
    document.title = active.label + " · ZenTrust";
    return () => { document.title = "ZenTrust"; };
  }, [active, path, moved]);

  const toggle = () => {
    localStorage.setItem(WIDE, wide ? "0" : "1");
    setWide(!wide);
  };

  return (
    <div className={(wide ? "shell wide" : "shell") + (menu ? " menu-open" : "")}>
      <header className="top">
        <button type="button" className="menu-toggle ghost" aria-label="Menu" aria-expanded={menu} aria-controls="rail" onClick={() => setMenu(!menu)}>
          <svg width="18" height="18" viewBox="0 0 20 20" fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" aria-hidden="true"><path d="M3 5h14M3 10h14M3 15h14" /></svg>
        </button>
        <div className="brand"><Mark />ZenTrust</div>
        <div className="where">Controller</div>
        <LiveIndicator />
      </header>
      <nav className="rail" id="rail" aria-label="Main menu">
        {rail.map((p) => (
          <a
            key={p.id}
            href={p.path}
            className={`nav${page === p.id ? " on" : ""}`}
            aria-current={page === p.id ? "page" : undefined}
            title={wide ? undefined : p.label}
          >
            <Icon name={p.icon} />
            <span>{p.label}</span>
          </a>
        ))}
        <div className="rail-foot">
          <AccountMenu me={me} items={own} page={page} wide={wide} density={density} logout={logout} />
          <button className="fold" aria-label={wide ? "Show icons only" : "Show names"} title={wide ? "Show icons only" : "Show names"} onClick={toggle}>
            <Icon name="collapse" size={16} />
          </button>
        </div>
      </nav>
      <main>
        {page === "overview" && <Overview me={me} />}
        {page === "networks" && <Networks canKeys={can(me, "keys")} canEdit={can(me, "groups")} canRule={can(me, "rules")} />}
        {page === "devices" && <DevicesSection canUpdate={can(me, "admins")} canRule={can(me, "rules")} canEdit={can(me, "devices")} canTag={can(me, "keys")} canKeys={can(me, "keys")} />}
        {page === "users" && <Users me={me} />}
        {page === "policy" && <Policy me={me} />}
        {page === "routing" && <RoutesPage canEdit={can(me, "keys")} owner={can(me, "admins")} />}
        {page === "monitor" && <Monitor me={me} />}
        {page === "system" && <System me={me} />}
        {page === "mine" && <MyDevices />}
        {page === "access" && <MyAccess />}
        {page === "account" && <Account me={me} />}
      </main>
    </div>
  );
}
