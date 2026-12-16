import { useState } from "react";
import { api, can, Group, Me, Role, User } from "../api";
import { act, Badge, Err, Page, Secret, splitList, useLoad } from "../ui";
import { AdminRoles, roleLabel, useRoleNames } from "./Roles";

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
  const [rolesVersion, setRolesVersion] = useState(0);
  const ROLES: (Role | "")[] = ["", ...useRoleNames(rolesVersion)];

  return (
    <Page title="Users and groups">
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
              {ROLES.map((r) => <option key={r} value={r}>{r ? roleLabel(r) : "no admin role"}</option>)}
            </select>
          )}
          <button disabled={!nu.username}>Add user</button>
        </form>
      )}
      <table>
        <thead><tr><th>User</th><th>Role</th><th>Groups</th><th>Sign-in</th><th /></tr></thead>
        <tbody>
          {(users.data ?? []).map((u) => (
            <UserRow key={u.id} u={u} me={me} roles={ROLES} onChange={reload} setErr={setErr} setSecret={setSecret} />
          ))}
        </tbody>
      </table>

      <h2>Groups</h2>
      <p className="muted">
        Rules grant access to groups. A user's devices carry the user's groups. Users and groups marked "directory" come from your
        identity provider over SCIM, and changes there reach this list, and the mesh, within seconds. Those marked "LDAP" come from
        LDAP or Active Directory at each sync. Membership of either kind of group comes from the directory.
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
            {can(me, "groups") && <button className="x" title="Delete group" onClick={() => confirm(`Delete group ${g.name}?`) && run(() => api.del(`/groups/${encodeURIComponent(g.name)}`))}>×</button>}
          </li>
        ))}
      </ul>

      <AdminRoles canEdit={admins} refresh={users.data} onChange={() => { setRolesVersion((v) => v + 1); users.reload(); }} />
    </Page>
  );
}

function UserRow({ u, me, roles, onChange, setErr, setSecret }: {
  u: User; me: Me; roles: string[]; onChange: () => void; setErr: (e: string | null) => void; setSecret: (s: { who: string; pw: string }) => void;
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
          <select value={u.role ?? ""} onChange={(e) => run(() => api.patch(`/users/${u.id}`, { role: e.target.value }))}>
            {roles.map((r) => <option key={r} value={r}>{r ? roleLabel(r) : "—"}</option>)}
          </select>
        ) : (u.role ? roleLabel(u.role) : "—")}
      </td>
      <td>
        {can(me, "groups") ? (
          <input value={groups} onChange={(e) => setGroups(e.target.value)} onBlur={() => groups !== u.groups.join(", ") && run(() => api.patch(`/users/${u.id}`, { groups: splitList(groups) }))} />
        ) : u.groups.join(", ")}
      </td>
      <td>{u.totp_enabled ? "password + authenticator" : "authenticator not set up"}</td>
      <td className="row-actions">
        {manage && u.id !== me.id && (
          <>
            <button className="ghost" onClick={() => run(async () => { const r = await api.post<{ temporary_password: string }>(`/users/${u.id}/reset-password`); setSecret({ who: u.username, pw: r.temporary_password }); })}>Reset password</button>
            {u.totp_enabled && <button className="ghost" onClick={() => confirm(`Reset ${u.username}'s authenticator?`) && run(() => api.post(`/users/${u.id}/reset-mfa`))}>Reset MFA</button>}
            <button className="ghost" onClick={() => run(() => api.patch(`/users/${u.id}`, { disabled: !u.disabled }))}>{u.disabled ? "Enable" : "Disable"}</button>
            <button className="danger" onClick={() => confirm(`Delete ${u.username} and all their devices?`) && run(() => api.del(`/users/${u.id}`))}>Delete</button>
          </>
        )}
      </td>
    </tr>
  );
}
