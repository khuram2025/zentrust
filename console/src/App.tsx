import { useEffect, useState } from "react";
import { api, ApiError, can, Me } from "./api";
import Login from "./pages/Login";
import Onboarding from "./pages/Onboarding";
import Overview from "./pages/Overview";
import Devices from "./pages/Devices";
import Users from "./pages/Users";
import Rules from "./pages/Rules";
import SetupKeys from "./pages/SetupKeys";
import ApiTokens from "./pages/ApiTokens";
import Audit from "./pages/Audit";
import Settings from "./pages/Settings";
import MyDevices from "./pages/MyDevices";
import Posture from "./pages/Posture";
import Requests from "./pages/Requests";
import MyAccess from "./pages/MyAccess";
import Account from "./pages/Account";
import Updates from "./pages/Updates";
import NetworkLock from "./pages/NetworkLock";
import Changes from "./pages/Changes";

type PageId =
  | "overview"
  | "devices"
  | "users"
  | "rules"
  | "posture"
  | "requests"
  | "changes"
  | "keys"
  | "updates"
  | "lock"
  | "tokens"
  | "audit"
  | "settings"
  | "mine"
  | "access"
  | "account";

const PAGES: { id: PageId; label: string; admin: boolean }[] = [
  { id: "overview", label: "Overview", admin: true },
  { id: "devices", label: "Devices", admin: true },
  { id: "users", label: "Users and groups", admin: true },
  { id: "rules", label: "Access rules", admin: true },
  { id: "posture", label: "Device health", admin: true },
  { id: "requests", label: "Access requests", admin: true },
  { id: "changes", label: "Pending changes", admin: true },
  { id: "keys", label: "Setup keys", admin: true },
  { id: "updates", label: "Client updates", admin: true },
  { id: "lock", label: "Network lock", admin: true },
  { id: "tokens", label: "API tokens", admin: true },
  { id: "audit", label: "Audit trail", admin: true },
  { id: "settings", label: "Settings", admin: true },
  { id: "mine", label: "My devices", admin: false },
  { id: "access", label: "Request access", admin: false },
  { id: "account", label: "Sign-in and passkeys", admin: false },
];

export default function App() {
  const [me, setMe] = useState<Me | null | undefined>(undefined);
  const [page, setPage] = useState<PageId>("overview");

  const refresh = () =>
    api
      .get<Me>("/me")
      .then(setMe)
      .catch((e) => (e instanceof ApiError && e.status === 401 ? setMe(null) : setMe(null)));

  useEffect(() => {
    refresh();
  }, []);

  useEffect(() => {
    if (me && !me.role) setPage("mine");
  }, [me]);

  if (me === undefined) return <div className="center">Loading…</div>;
  if (me === null) return <Login onSignedIn={setMe} />;
  if (!me.mfa_ok || me.password_reset) return <Onboarding me={me} onDone={setMe} />;

  const logout = async () => {
    await api.post("/logout").catch(() => {});
    setMe(null);
  };
  const visible = PAGES.filter((p) => (p.admin ? !!me.role : true));

  return (
    <div className="shell">
      <nav className="side">
        <div className="brand">ZenTrust</div>
        {visible.map((p) => (
          <button key={p.id} className={page === p.id ? "nav on" : "nav"} onClick={() => setPage(p.id)}>
            {p.label}
          </button>
        ))}
        <div className="who">
          <div>{me.display_name || me.username}</div>
          <small>{me.role?.replace("_", " ") ?? "user"}</small>
          <button className="ghost" onClick={logout}>Sign out</button>
        </div>
      </nav>
      <main>
        {page === "overview" && <Overview />}
        {page === "devices" && <Devices canEdit={can(me, "devices")} canTag={can(me, "keys")} />}
        {page === "users" && <Users me={me} />}
        {page === "rules" && <Rules canEdit={can(me, "rules")} />}
        {page === "keys" && <SetupKeys canEdit={can(me, "keys")} />}
        {page === "updates" && <Updates canEdit={can(me, "admins")} />}
        {page === "lock" && <NetworkLock canEdit={can(me, "admins")} />}
        {page === "tokens" && <ApiTokens canEdit={can(me, "admins")} />}
        {page === "audit" && <Audit />}
        {page === "settings" && <Settings canEdit={can(me, "admins")} />}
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
