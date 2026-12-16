import { useState } from "react";
import { api, LdapConfig, LdapReport, LdapStatus } from "../api";
import { act, Err, useLoad } from "../ui";

const base = {
  enabled: false,
  url: "",
  starttls: false,
  bind_dn: "",
  bind_password: "",
  ca_pem: null,
  user_base: "",
  group_base: "",
  display_name_attr: "displayName",
  group_name_attr: "cn",
  member_attr: "member",
  interval_minutes: 15,
};

/** Active Directory defaults. */
export function newLdap(): LdapConfig {
  return {
    ...base,
    user_filter: "(&(objectClass=user)(objectCategory=person))",
    username_attr: "sAMAccountName",
    id_attr: "objectGUID",
    group_filter: "(objectClass=group)",
  };
}

const openLdap: Partial<LdapConfig> = {
  user_filter: "(objectClass=inetOrgPerson)",
  username_attr: "uid",
  id_attr: "entryUUID",
  group_filter: "(objectClass=groupOfNames)",
};
const activeDirectory: Partial<LdapConfig> = {
  user_filter: "(&(objectClass=user)(objectCategory=person))",
  username_attr: "sAMAccountName",
  id_attr: "objectGUID",
  group_filter: "(objectClass=group)",
};

/** The LDAP part of the settings form. */
export function LdapFields({ l, set, off }: { l: LdapConfig; set: (p: Partial<LdapConfig>) => void; off: boolean }) {
  const text = (label: string, k: keyof LdapConfig, placeholder = "") => (
    <label>
      {label}
      <input disabled={off} value={String(l[k] ?? "")} placeholder={placeholder} onChange={(e) => set({ [k]: e.target.value } as Partial<LdapConfig>)} />
    </label>
  );
  return (
    <>
      <p className="muted small">
        Read only: ZenTrust never writes to the directory. Admin roles are never taken from it. Users it creates sign in with single sign-on.{" "}
        {!off && (
          <>
            Presets: <button type="button" className="link" onClick={() => set(activeDirectory)}>Active Directory</button>{" "}
            <button type="button" className="link" onClick={() => set(openLdap)}>OpenLDAP</button>
          </>
        )}
      </p>
      <label className="check">
        <input type="checkbox" disabled={off} checked={l.enabled} onChange={(e) => set({ enabled: e.target.checked })} />
        Sync on a schedule
      </label>
      {text("Server URL (ldaps://, or ldap:// with StartTLS)", "url", "ldaps://dc1.corp.example.com")}
      <label className="check">
        <input type="checkbox" disabled={off} checked={l.starttls} onChange={(e) => set({ starttls: e.target.checked })} />
        Use StartTLS (for ldap:// URLs; plaintext is never used)
      </label>
      {text("Bind DN of a read-only service account", "bind_dn", "CN=zentrust-sync,OU=Service,DC=corp,DC=example,DC=com")}
      <label>
        Bind password
        <input type="password" disabled={off} value={l.bind_password} placeholder="leave blank to keep the saved one" autoComplete="new-password" onChange={(e) => set({ bind_password: e.target.value })} />
      </label>
      {text("Users: base DN", "user_base", "OU=People,DC=corp,DC=example,DC=com")}
      {text("Users: filter", "user_filter")}
      {text("Username attribute (match the SSO username claim)", "username_attr")}
      {text("Display name attribute", "display_name_attr")}
      {text("Stable id attribute", "id_attr")}
      {text("Groups: base DN", "group_base", "OU=Groups,DC=corp,DC=example,DC=com")}
      {text("Groups: filter (limit it to the groups your rules use)", "group_filter")}
      {text("Group name attribute", "group_name_attr")}
      {text("Member attribute", "member_attr")}
      <label>
        Sync every (minutes)
        <input type="number" min={5} max={1440} disabled={off} value={l.interval_minutes} onChange={(e) => set({ interval_minutes: Number(e.target.value) })} />
      </label>
      <label>
        CA certificate of the directory, if it uses a private CA (PEM)
        <textarea disabled={off} value={l.ca_pem ?? ""} onChange={(e) => set({ ca_pem: e.target.value || null })} />
      </label>
    </>
  );
}

function ReportView({ r }: { r: LdapReport }) {
  const when = new Date(r.at * 1000).toLocaleString();
  if (!r.ok) return <div className="error">Sync failed at {when}: {r.error}</div>;
  return (
    <div className="ldap-report">
      <p>
        {r.dry_run ? "Preview" : r.applied ? "Applied" : "Not applied"} at {when}: the directory has {r.users_seen} users and {r.groups_seen} groups.
      </p>
      {r.stopped && <div className="error">Stopped before changing anything: {r.stopped}.</div>}
      <ul>
        <li>{r.created} users to create, {r.updated} to update</li>
        <li>{r.disabled} to disable, {r.enabled} to enable again</li>
        <li>{r.groups_created} groups to create; {r.memberships_added} memberships to add, {r.memberships_removed} to remove</li>
        {r.skipped > 0 && <li>{r.skipped} directory entries skipped</li>}
      </ul>
      {r.skipped_list.length > 0 && (
        <ul className="muted small">
          {r.skipped_list.map((s) => <li key={s}>{s}</li>)}
        </ul>
      )}
    </div>
  );
}

/** Status, preview and sync now, under the settings form. */
export function LdapSync({ canRun, settings }: { canRun: boolean; settings: unknown }) {
  // loads again whenever the settings were saved and reloaded
  const { data, error, reload } = useLoad(() => api.get<LdapStatus>("/ldap/status"), [settings]);
  const [err, setErr] = useState<string | null>(null);
  const [report, setReport] = useState<LdapReport | null>(null);
  const run = act(setErr, (r) => {
    setReport(r as LdapReport);
    reload();
  });
  if (!data?.configured) return null;
  const sync = (body: object) => run(() => api.post<LdapReport>("/ldap/sync", body));
  const shown = report ?? data.last;
  return (
    <section className="card">
      <h3>Directory sync (LDAP)</h3>
      <Err msg={error ?? err} />
      <p>
        {data.users} users and {data.groups} groups come from the directory. {data.enabled ? "Scheduled sync is on." : "Scheduled sync is off."}
      </p>
      {shown && <ReportView r={shown} />}
      {canRun && (
        <p>
          <button type="button" onClick={() => sync({ dry_run: true })}>Preview</button>{" "}
          <button type="button" onClick={() => sync({})}>Sync now</button>{" "}
          {shown?.stopped && (
            <button type="button" className="danger" onClick={() => sync({ force: true })}>Apply anyway</button>
          )}
        </p>
      )}
      <p className="muted small">Sync uses the saved settings.</p>
    </section>
  );
}
