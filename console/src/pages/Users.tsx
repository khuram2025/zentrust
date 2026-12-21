import { useState } from "react";
import { api, can, Group, Me, Role, User } from "../api";
import { act, Badge, confirmAction, Err, Page, Secret, splitList, useLoad } from "../ui";

const ROLES: (Role | "")[] = ["", "owner", "network_admin", "policy_admin", "helpdesk", "auditor"];

export default function Users({ me }: { me: Me }) {
  const users = useLoad(() => api.get<User[]>("/users"));
  const groups = useLoad(() => api.get<Group[]>("/groups"));
  const [err, setErr] = useState<string | null>(null);
  const [secret, setSecret] = useState<{ who: string; pw: string } | null>(null);
  const [nu, setNu] = useState({ username: "", display_name: "", role: "" as Role | "", groups: "" });
  const [ng, setNg] = useState("");
  const reload = () => {
    users.reload();
    groups.reload();
  };
  const run = act(setErr, reload);
  const admins = can(me, "admins");

  return (
    <Page title="Users" description="People who sign in, their roles, and the groups that rules name.">
      <Err msg={users.error ?? groups.error ?? err} />
      {secret && <Secret label={`Temporary password for ${secret.who}. They choose their own at first sign-in.`} value={secret.pw} onDone={() => setSecret(null)} />}
      {can(me, "users") && (
        <form
          className="inline-form"
          onSubmit={(e) => {
            e.preventDefault();
            run(async () => {
              const r = await api.post<{ temporary_password: string }>("/users", {
                username: nu.username,
                display_name: nu.display_name,
                role: nu.role || null,
                groups: splitList(nu.groups),
              });
              setSecret({ who: nu.username, pw: r.temporary_password });
              setNu({ username: "", display_name: "", role: "", groups: "" });
            });
          }}
        >
          <input placeholder="username" value={nu.username} onChange={(e) => setNu({ ...nu, username: e.target.value })} />
          <input placeholder="display name" value={nu.display_name} onChange={(e) => setNu({ ...nu, display_name: e.target.value })} />
          <input placeholder="groups (comma separated)" value={nu.groups} onChange={(e) => setNu({ ...nu, groups: e.target.value })} />
          {admins && (
            <select value={nu.role} onChange={(e) => setNu({ ...nu, role: e.target.value as Role | "" })}>
              {ROLES.map((r) => <option key={r} value={r}>{r ? r.replace("_", " ") : "no admin role"}</option>)}
            </select>
          )}
          <button disabled={!nu.username}>Add user</button>
        </form>
      )}
      <table>
        <thead><tr><th>User</th><th>Role</th><th>Groups</th><th>Sign-in</th><th /></tr></thead>
        <tbody>
          {(users.data ?? []).map((u) => (
            <UserRow key={u.id} u={u} me={me} onChange={reload} setErr={setErr} setSecret={setSecret} />
          ))}
        </tbody>
      </table>

      <h2>Groups</h2>
      <p className="muted">
        Rules grant access to groups. A user's devices carry the user's groups. Users and groups marked "directory" come from your
        identity provider over SCIM, and changes there reach this list, and the mesh, within seconds.
        {(users.data?.some((u) => u.ldap) || groups.data?.some((g) => g.ldap)) &&
          ' Those marked "LDAP" come from LDAP or Active Directory at each sync.'}
        {" "}Membership of a directory group comes from the directory.
      </p>
      {can(me, "groups") && (
        <form className="inline-form" onSubmit={(e) => { e.preventDefault(); run(async () => { await api.post("/groups", { name: ng }); setNg(""); }); }}>
          <input placeholder="group name" value={ng} onChange={(e) => setNg(e.target.value)} />
          <button disabled={!ng}>Add group</button>
        </form>
      )}
      <ul className="chips">
        {(groups.data ?? []).map((g) => (
          <li key={g.name}>
            <Badge kind="group">group:{g.name}</Badge>
            {(g.scim || g.ldap) && g.display_name && <span className="muted small"> {g.display_name} ({g.ldap ? "LDAP" : "directory"})</span>}
            {can(me, "groups") && <button className="x" title="Delete group" onClick={() => confirmAction({ title: `Delete group ${g.name}?`, body: "Rules that name this group stop matching its members.", action: "Delete group", danger: true })
              .then(async (ok) => ok && run(() => api.del(`/groups/${encodeURIComponent(g.name)}`)))}>×</button>}
          </li>
        ))}
      </ul>
    </Page>
  );
}

/** Whether two group lists hold the same names, ignoring order, spacing and repeats. */
function sameGroups(a: string[], b: string[]) {
  const set = (l: string[]) => [...new Set(l.map((g) => g.trim()).filter(Boolean))].sort().join("\n");
  return set(a) === set(b);
}

function UserRow({ u, me, onChange, setErr, setSecret }: {
  u: User; me: Me; onChange: () => void; setErr: (e: string | null) => void; setSecret: (s: { who: string; pw: string }) => void;
}) {
  const [groups, setGroups] = useState(u.groups.join(", "));
  const run = act(setErr, onChange);
  const manage = can(me, "users") && (!u.role || can(me, "admins"));
  return (
    <tr>
      <td>
        <b>{u.username}</b> <span className="muted">{u.display_name}</span>
        {u.scim && <Badge kind="sel">directory</Badge>}
        {u.ldap && <Badge kind="sel">LDAP</Badge>}
        {u.disabled && <Badge kind="revoked">disabled</Badge>}
        {u.locked && <Badge kind="pending">locked</Badge>}
      </td>
      <td>
        {can(me, "admins") ? (
          <select aria-label={`Role of ${u.username}`} value={u.role ?? ""} onChange={(e) => {
            // the select stays on the saved role until the change is confirmed and saved
            const role = e.target.value;
            confirmAction({
              title: `Change ${u.username}'s role?`,
              body: `${u.username} changes from ${u.role ? u.role.replace("_", " ") : "no admin role"} to ${role ? role.replace("_", " ") : "no admin role"}` +
                (u.id === me.id ? ". This is your own account; you may lose access to this page." : "."),
              action: "Change role",
              danger: true,
            }).then(async (ok) => ok && run(() => api.patch(`/users/${u.id}`, { role })));
          }}>
            {ROLES.map((r) => <option key={r} value={r}>{r ? r.replace("_", " ") : "—"}</option>)}
          </select>
        ) : (u.role?.replace("_", " ") ?? "—")}
      </td>
      <td>
        {can(me, "groups") ? (
          <form className="row" onSubmit={(e) => {
            e.preventDefault();
            const next = splitList(groups);
            run(async () => { await api.patch(`/users/${u.id}`, { groups: next }); setGroups(next.join(", ")); });
          }}>
            <input aria-label={`Groups of ${u.username}`} value={groups} onChange={(e) => setGroups(e.target.value)} />
            {!sameGroups(splitList(groups), u.groups) && <>
              <button>Save</button>
              <button type="button" className="ghost" onClick={() => setGroups(u.groups.join(", "))}>Cancel</button>
            </>}
          </form>
        ) : u.groups.join(", ")}
      </td>
      <td>{u.totp_enabled ? "password + authenticator" : "authenticator not set up"}</td>
      <td className="row-actions">
        {manage && u.id !== me.id && (
          <>
            <button className="ghost" onClick={() => run(async () => { const r = await api.post<{ temporary_password: string }>(`/users/${u.id}/reset-password`); setSecret({ who: u.username, pw: r.temporary_password }); })}>Reset password</button>
            {u.totp_enabled && <button className="ghost" onClick={() => confirmAction({ title: `Reset ${u.username}'s authenticator?`, body: "Their current authenticator stops working and they set up a new one.", action: "Reset MFA", danger: true })
              .then(async (ok) => ok && run(() => api.post(`/users/${u.id}/reset-mfa`)))}>Reset MFA</button>}
            <button className="ghost" onClick={() => run(() => api.patch(`/users/${u.id}`, { disabled: !u.disabled }))}>{u.disabled ? "Enable" : "Disable"}</button>
            <button className="danger" onClick={() => confirmAction({ title: `Delete ${u.username}?`, body: "The user and all their devices are deleted.", action: "Delete user", danger: true })
              .then(async (ok) => ok && run(() => api.del(`/users/${u.id}`)))}>Delete</button>
          </>
        )}
      </td>
    </tr>
  );
}
