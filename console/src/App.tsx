import { useEffect, useState } from "react";
import { api, ApiError, can, Me } from "./api";
import { Icon, Mark } from "./icons";
import { followLinks, navigate, useLocation } from "./nav";
import Login from "./pages/Login";
import Onboarding from "./pages/Onboarding";
import Overview from "./pages/Overview";
import Networks from "./pages/Networks";
import Topology from "./pages/Topology";
import Devices from "./pages/Devices";
import Users from "./pages/Users";
import Rules from "./pages/Rules";
import SetupKeys from "./pages/SetupKeys";
import ApiTokens from "./pages/ApiTokens";
import Audit from "./pages/Audit";
import Settings from "./pages/Settings";
import Appliance from "./pages/Appliance";
import MyDevices from "./pages/MyDevices";
import Posture from "./pages/Posture";
import Requests from "./pages/Requests";
import MyAccess from "./pages/MyAccess";
import Account from "./pages/Account";
import NetworkLock from "./pages/NetworkLock";
import Changes from "./pages/Changes";

type PageId =
  | "topology"
  | "overview"
  | "networks"
  | "devices"
  | "users"
  | "rules"
  | "posture"
  | "requests"
  | "changes"
  | "keys"
  | "lock"
  | "tokens"
  | "audit"
  | "settings"
  | "appliance"
  | "mine"
  | "access"
  | "account";

const PAGES: { id: PageId; path: string; label: string; admin: boolean }[] = [
  { id: "overview", path: "/overview", label: "Security dashboard", admin: true },
  { id: "topology",path:"/topology",label:"Live topology",admin:true },
  { id: "networks", path: "/networks", label: "Networks", admin: true },
  { id: "devices", path: "/devices", label: "Devices", admin: true },
  { id: "users", path: "/users", label: "Users and groups", admin: true },
  { id: "rules", path: "/firewall-rules", label: "Firewall rules", admin: true },
  { id: "posture", path: "/health-checks", label: "Health checks", admin: true },
  { id: "requests", path: "/access-requests", label: "Access requests", admin: true },
  { id: "changes", path: "/pending-changes", label: "Pending changes", admin: true },
  { id: "keys", path: "/setup-keys", label: "Setup keys", admin: true },
  { id: "lock", path: "/network-lock", label: "Network lock", admin: true },
  { id: "tokens", path: "/api-tokens", label: "API tokens", admin: true },
  { id: "audit", path: "/activity", label: "Activity", admin: true },
  { id: "settings", path: "/settings", label: "Settings", admin: true },
  { id: "appliance", path: "/system", label: "Appliance", admin: true },
  { id: "mine", path: "/my-devices", label: "My devices", admin: false },
  { id: "access", path: "/request-access", label: "Request access", admin: false },
  { id: "account", path: "/account", label: "Sign-in and passkeys", admin: false },
];

/** Adds `query` to `path`, keeping what `path` already carries. */
function withQuery(path: string, query: URLSearchParams) {
  const [base, own = ""] = path.split("?");
  const next = new URLSearchParams(own);
  query.forEach((v, k) => { if (!next.has(k)) next.set(k, v); });
  return base + (next.size ? "?" + next : "");
}

// Retired and renamed addresses: bookmarks and links keep working, with their query string.
const MOVED: Partial<Record<string, (q: URLSearchParams) => string>> = {
  "/security-assistant": (q) => withQuery("/overview", q),
  "/simulator": (q) => withQuery("/firewall-rules", q),
  "/firewall": (q) => withQuery("/firewall-rules?tab=reach", q),
  "/recovery": (q) => {
    // one device opens on its Health tab; otherwise the devices that need attention
    const device = q.get("device");
    const rest = new URLSearchParams(q);
    rest.delete("device");
    return withQuery(device ? "/devices?" + new URLSearchParams({ device, tab: "health" }) : "/devices?attention=1", rest);
  },
  "/client-updates": (q) => withQuery("/devices", q),
  "/access-rules": (q) => withQuery("/firewall-rules", q),
  "/device-health": (q) => withQuery("/health-checks", q),
  "/audit-trail": (q) => withQuery("/activity", q),
};

// where a thin line splits the rail: rules, then the appliance, then one's own things
const SPLIT: PageId[] = ["rules", "keys", "mine"];
const WIDE = "zt-nav-wide";
const QUIET = "zt-changes-quiet";

/** Two letters for the corner picture: "Sara Khan" is SK, "admin" is A. */
function initials(name: string): string {
  const w = name.split(/[\s._-]+/).filter(Boolean);
  return ((w[0]?.[0] ?? "?") + (w.length > 1 ? w[w.length - 1][0] : "")).toUpperCase();
}

export default function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  // failed session checks in a row that were not a 401; the session stays as it was
  const [failures, setFailures] = useState(0);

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
          <div className="banner warn" role="status">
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
    await api.post("/logout").catch(() => {});
    window.history.replaceState(null, "", "/");
    setMe(null);
  };
  return <Console me={me} logout={logout} />;
}

function Console({ me, logout }: { me: Me; logout: () => void }) {
  const [wide, setWide] = useState(() => localStorage.getItem(WIDE) !== "0");
  const { pathname: path, params } = useLocation();
  const moved = MOVED[path.replace(/\/+$/, "")];
  const visible = PAGES.filter((p) => (p.admin ? !!me.role : true));
  // Match only routes available to this session, including on direct entry.
  const active = visible.find((p) => p.path === path.replace(/\/+$/, "")) ?? visible[0];
  // nothing renders for an old address while it moves to the new one
  const page = moved ? null : active.id;

  // Pending changes leaves the rail while two-person approval is off and nothing waits; its address still works.
  // It starts from what this browser last saw (hidden on a first visit), so the item does not flash in and out while the answer loads.
  const [quiet, setQuiet] = useState(() => localStorage.getItem(QUIET) !== "0");
  useEffect(() => {
    if (!me.role) return;
    let live = true;
    const settle = (q: boolean) => {
      if (!live) return;
      localStorage.setItem(QUIET, q ? "1" : "0");
      setQuiet(q);
    };
    const check = () =>
      Promise.all([api.get<{ two_person_approval: boolean }>("/settings"), api.get<{ state: string }[]>("/changes")])
        .then(([s, c]) => settle(!s.two_person_approval && !c.some((x) => x.state === "pending")))
        .catch(() => live && setQuiet(false));
    check();
    const timer = window.setInterval(check, 30000);
    return () => { live = false; window.clearInterval(timer); };
  }, [path, me.role]);
  const rail = visible.filter((p) => !(p.id === "changes" && quiet && page !== "changes"));

  // Every link to a console page, not only the rail, opens without reloading the console.
  useEffect(() => followLinks((p) => p === "/" || p in MOVED || PAGES.some((x) => x.path === p)), []);

  useEffect(() => {
    // An old address goes to its new home, without adding a Back step.
    if (moved) return navigate(moved(params), true);
    // Normalize the root, unknown paths and unavailable pages without adding a Back step.
    if (path !== active.path) navigate(active.path, true);
    document.title = active.label + " · ZenTrust";
    return () => { document.title = "ZenTrust"; };
  }, [active, path, moved, params]);

  const name = me.display_name || me.username;
  const toggle = () => {
    localStorage.setItem(WIDE, wide ? "0" : "1");
    setWide(!wide);
  };

  return (
    <div className={wide ? "shell wide" : "shell"}>
      <header className="top">
        <div className="brand"><Mark />ZenTrust</div>
        <div className="where">Controller</div>
        <div className="who">
          <span className="avatar" aria-hidden="true">{initials(name)}</span>
          <div>{name}<small>{me.role?.replace("_", " ") ?? "user"}</small></div>
          <button className="ghost" onClick={logout}>Sign out</button>
        </div>
      </header>
      <nav className="rail">
        {rail.map((p) => (
          <a
            key={p.id}
            href={p.path}
            className={`nav${page === p.id ? " on" : ""}${SPLIT.includes(p.id) ? " split" : ""}`}
            aria-current={page === p.id ? "page" : undefined}
            title={wide ? undefined : p.label}
          >
            <Icon name={p.id} />
            <span>{p.label}</span>
          </a>
        ))}
        <button className="fold" aria-label={wide ? "Show icons only" : "Show names"} title={wide ? "Show icons only" : "Show names"} onClick={toggle}>
          <Icon name="collapse" size={16} />
        </button>
      </nav>
      <main>
        {!me.mfa_required && me.role && (
          <p className="banner warn" role="status">
            Console sign-in does not require MFA. Anyone with a password can sign in with it alone. Turn MFA on in Settings before real use.
          </p>
        )}
        {page === "overview" && <Overview />}
        {page === "topology" && <Topology/>}
        {page === "networks" && <Networks canKeys={can(me,"keys")} canEdit={can(me, "groups")} canRule={can(me, "rules")} />}
        {page === "devices" && <Devices canUpdate={can(me, "admins")} canRule={can(me, "rules")} canEdit={can(me, "devices")} canTag={can(me, "keys")} />}
        {page === "users" && <Users me={me} />}
        {page === "rules" && <Rules canEdit={can(me, "rules")} />}
        {page === "keys" && <SetupKeys canEdit={can(me, "keys")} />}
        {page === "lock" && <NetworkLock canEdit={can(me, "admins")} />}
        {page === "tokens" && <ApiTokens canEdit={can(me, "admins")} />}
        {page === "audit" && <Audit />}
        {page === "settings" && <Settings canEdit={can(me, "admins")} canRule={can(me, "rules")} />}
        {page === "appliance" && <Appliance />}
        {page === "posture" && <Posture canEdit={can(me, "rules")} />}
        {page === "requests" && <Requests me={me} canDecide={can(me, "rules")} />}
        {page === "changes" && <Changes me={me} canDecide={can(me, "rules")} />}
        {page === "mine" && <MyDevices />}
        {page === "access" && <MyAccess />}
        {page === "account" && <Account me={me} />}
      </main>
    </div>
  );
}
