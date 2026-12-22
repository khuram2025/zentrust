import { useState } from "react";
import { api, can, Group, Me, Role, Rule, User, when } from "../api";
import { DataTable } from "../table";
import { act, Badge, confirmAction, Empty, Err, Page, Panel, Secret, splitList, useLoad } from "../ui";
import { useParams } from "./security";

const ROLES: (Role | "")[] = ["", "owner", "network_admin", "policy_admin", "helpdesk", "auditor"];
const roleName = (r: Role | "" | null) => (r ? r.replace("_", " ") : "no admin role");

/** What sets this account apart: where it comes from, and why it may not sign in. */
function Marks({ u }: { u: User }) {
  return <>
    {u.scim && <Badge kind="sel">directory</Badge>}
    {u.ldap && <Badge kind="sel">LDAP</Badge>}
    {u.disabled && <Badge kind="revoked">disabled</Badge>}
    {u.locked && <Badge kind="pending">locked</Badge>}
  </>;
}

type Shown = { who: string; pw: string };

/** Users, Users: everyone who signs in; a row opens what can be changed about one person. */
export function UsersPage({ me }: { me: Me }) {
  const users = useLoad(() => api.get<User[]>("/users"));
  const { params, change } = useParams();
  const [err, setErr] = useState<string | null>(null);
  const [secret, setSecret] = useState<Shown | null>(null);
  const [adding, add] = useState(false);
  const blank = { username: "", display_name: "", role: "" as Role | "", groups: "" };
  const [nu, setNu] = useState(blank);
  const run = act(setErr, users.reload);
  const open = users.data?.find((u) => u.id === params.get("user"));
  const close = () => change({ user: "" }, true);
  return (
    <Page title="Users" description="People who sign in to the console or add devices, with their role and groups."
      actions={can(me, "users") && !adding && <button onClick={() => add(true)}>Add user</button>}
      panel={open && <Panel title={open.username} sub={<Marks u={open} />} onClose={close}>
        <UserDetails key={open.id} u={open} me={me} reload={users.reload} close={close} setSecret={setSecret} />
      </Panel>}>
      <Err msg={users.error ?? err} />
      {secret && <Secret label={`Temporary password for ${secret.who}. They choose their own at first sign-in.`} value={secret.pw} onDone={() => setSecret(null)} />}
      {adding && <form className="card inline-form" aria-label="New user" onSubmit={(e) => {
        e.preventDefault();
        run(async () => {
          const r = await api.post<{ temporary_password: string }>("/users", {
            username: nu.username, display_name: nu.display_name, role: nu.role || null, groups: splitList(nu.groups),
          });
          setSecret({ who: nu.username, pw: r.temporary_password });
          setNu(blank);
          add(false);
        });
      }}>
        <label>Username<input autoFocus value={nu.username} onChange={(e) => setNu({ ...nu, username: e.target.value })} /></label>
        <label>Display name<input value={nu.display_name} onChange={(e) => setNu({ ...nu, display_name: e.target.value })} /></label>
        <label>Groups<input placeholder="separated by commas" value={nu.groups} onChange={(e) => setNu({ ...nu, groups: e.target.value })} /></label>
        {can(me, "admins") && <label>Role<select value={nu.role} onChange={(e) => setNu({ ...nu, role: e.target.value as Role | "" })}>
          {ROLES.map((r) => <option key={r} value={r}>{roleName(r)}</option>)}
        </select></label>}
        <button disabled={!nu.username}>Add user</button>
        <button type="button" className="ghost" onClick={() => add(false)}>Cancel</button>
      </form>}
      {users.data && <DataTable id="users" label="Users" rows={users.data} rowKey={(u) => u.id} open={open?.id} onOpen={(u) => change({ user: u.id })}
        search={{ label: "Search users", text: (u) => [u.username, u.display_name, roleName(u.role), ...u.groups].join(" ") }}
        columns={[
          { id: "user", label: "User", fixed: true, sort: (u) => u.username, cell: (u) => <><b>{u.username}</b> <span className="muted">{u.display_name}</span> <Marks u={u} /></> },
          { id: "role", label: "Role", sort: (u) => u.role, cell: (u) => (u.role ? roleName(u.role) : <span className="muted">—</span>) },
          { id: "groups", label: "Groups", sort: (u) => u.groups.length, cell: (u) => u.groups.map((g) => <Badge key={g} kind="group">{g}</Badge>) },
          { id: "signin", label: "Authenticator", sort: (u) => u.totp_enabled, cell: (u) => (u.totp_enabled ? "Set up" : <span className="muted">Not set up</span>) },
          { id: "created", label: "Added", off: true, sort: (u) => u.created_at, cell: (u) => when(u.created_at) },
        ]} />}
    </Page>
  );
}

/** Whether two group lists hold the same names, ignoring order, spacing and repeats. */
function sameGroups(a: string[], b: string[]) {
  const set = (l: string[]) => [...new Set(l.map((g) => g.trim()).filter(Boolean))].sort().join("\n");
  return set(a) === set(b);
}

function UserDetails({ u, me, reload, close, setSecret }: { u: User; me: Me; reload: () => void; close: () => void; setSecret: (s: Shown) => void }) {
  const [groups, setGroups] = useState(u.groups.join(", "));
  const [err, setErr] = useState<string | null>(null);
  const run = act(setErr, reload);
  const manage = can(me, "users") && (!u.role || can(me, "admins")) && u.id !== me.id;
  const changed = !sameGroups(splitList(groups), u.groups);
  return <>
    <Err msg={err} />
    <dl className="facts">
      <dt>Name</dt><dd>{u.display_name || "—"}</dd>
      <dt>Role</dt><dd>{can(me, "admins") ? (
        <select aria-label={`Role of ${u.username}`} value={u.role ?? ""} onChange={(e) => {
          // the select stays on the saved role until the change is confirmed and saved
          const role = e.target.value as Role | "";
          confirmAction({
            title: `Change ${u.username}'s role?`,
            body: `${u.username} changes from ${roleName(u.role)} to ${roleName(role)}` +
              (u.id === me.id ? ". This is your own account; you may lose access to this page." : "."),
            action: "Change role",
            danger: true,
          }).then(async (ok) => ok && run(() => api.patch(`/users/${u.id}`, { role })));
        }}>
          {ROLES.map((r) => <option key={r} value={r}>{roleName(r)}</option>)}
        </select>
      ) : roleName(u.role)}</dd>
      <dt>Sign-in</dt><dd>{u.totp_enabled ? "Password and authenticator" : "Authenticator not set up"}</dd>
      <dt>Added</dt><dd>{when(u.created_at)}</dd>
    </dl>
    <h3>Groups</h3>
    {can(me, "groups") ? (
      <form className="row" onSubmit={(e) => {
        e.preventDefault();
        const next = splitList(groups);
        run(async () => { await api.patch(`/users/${u.id}`, { groups: next }); setGroups(next.join(", ")); });
      }}>
        <input aria-label={`Groups of ${u.username}`} placeholder="separated by commas" value={groups} onChange={(e) => setGroups(e.target.value)} />
        {changed && <>
          <button>Save</button>
          <button type="button" className="ghost" onClick={() => setGroups(u.groups.join(", "))}>Cancel</button>
        </>}
      </form>
    ) : <p>{u.groups.join(", ") || "None"}</p>}
    <p className="caveat">Rules grant access to groups. This user's devices carry them.</p>
    {manage && <>
      <h3>Account</h3>
      <div className="row wrap">
        <button className="ghost" onClick={() => run(async () => { const r = await api.post<{ temporary_password: string }>(`/users/${u.id}/reset-password`); setSecret({ who: u.username, pw: r.temporary_password }); close(); })}>Reset password</button>
        {u.totp_enabled && <button className="ghost" onClick={() => confirmAction({ title: `Reset ${u.username}'s authenticator?`, body: "Their current authenticator stops working and they set up a new one.", action: "Reset MFA", danger: true })
          .then(async (ok) => ok && run(() => api.post(`/users/${u.id}/reset-mfa`)))}>Reset MFA</button>}
        <button className="ghost" onClick={() => run(() => api.patch(`/users/${u.id}`, { disabled: !u.disabled }))}>{u.disabled ? "Enable" : "Disable"}</button>
        <button className="danger" onClick={() => confirmAction({ title: `Delete ${u.username}?`, body: "The user and all their devices are deleted.", action: "Delete user", danger: true })
          .then(async (ok) => ok && run(async () => { await api.del(`/users/${u.id}`); close(); }))}>Delete</button>
      </div>
    </>}
    <p><a href={"/monitor?q=" + u.id}>Activity of this user</a></p>
  </>;
}

/** Users, Groups: what rules name, with who is in each and which rules use it. */
export function GroupsPage({ me }: { me: Me }) {
  const groups = useLoad(() => api.get<Group[]>("/groups"));
  const users = useLoad(() => api.get<User[]>("/users"));
  const rules = useLoad(() => api.get<Rule[]>("/rules"));
  const { params, change } = useParams();
  const [err, setErr] = useState<string | null>(null);
  const [ng, setNg] = useState("");
  const [choice, choose] = useState("");
  const reload = () => { groups.reload(); users.reload(); };
  const run = act(setErr, reload);
  const edit = can(me, "groups");
  const members = (g: Group) => (users.data ?? []).filter((u) => u.groups.includes(g.name));
  const used = (g: Group) => (rules.data ?? []).filter((r) => [...r.src, ...r.dst].includes("group:" + g.name));
  const from = (g: Group) => (g.ldap ? "LDAP" : g.scim ? "Directory" : "");
  const open = groups.data?.find((g) => g.name === params.get("group"));
  const close = () => change({ group: "" }, true);
  const setMember = (u: User, g: Group, on: boolean) =>
    run(() => api.patch(`/users/${u.id}`, { groups: on ? [...u.groups, g.name] : u.groups.filter((x) => x !== g.name) }));
  const others = open ? (users.data ?? []).filter((u) => !u.groups.includes(open.name)) : [];
  return (
    <Page title="Groups" description="Rules grant access to groups, and a user's devices carry the user's groups."
      panel={open && <Panel title={open.display_name || open.name} sub={from(open) && <Badge kind="sel">{from(open)}</Badge>} onClose={close}>
        <Err msg={err} />
        <p>In rules this is <code>group:{open.name}</code></p>
        <h3>Members</h3>
        {members(open).length ? <table><tbody>{members(open).map((u) => (
          <tr key={u.id}><td><a href={"/users?user=" + u.id}>{u.username}</a> <span className="muted">{u.display_name}</span></td>
            <td className="row-actions">{edit && !from(open) && <button className="ghost" onClick={() => setMember(u, open, false)}>Remove</button>}</td></tr>
        ))}</tbody></table> : <p className="muted">No one is in this group.</p>}
        {from(open) ? <p className="caveat">Membership comes from your {open.ldap ? "directory at each LDAP sync" : "identity provider, within seconds of a change there"}.</p>
          : edit && !!others.length && <form className="row" onSubmit={(e) => { e.preventDefault(); const u = others.find((x) => x.id === choice); if (u) { choose(""); setMember(u, open, true); } }}>
            <select aria-label="User to add" value={choice} onChange={(e) => choose(e.target.value)}>
              <option value="">Choose a user</option>
              {others.map((u) => <option key={u.id} value={u.id}>{u.username}</option>)}
            </select>
            <button disabled={!choice}>Add</button>
          </form>}
        <h3>Rules that name it</h3>
        {used(open).length ? <ul>{used(open).map((r) => <li key={r.id}><a href={"/policy?edit=" + r.id}>{r.name}</a></li>)}</ul> : <p className="muted">None.</p>}
        {edit && <p><button className="danger" onClick={() => confirmAction({ title: `Delete group ${open.name}?`, body: "Rules that name this group stop matching its members.", action: "Delete group", danger: true })
          .then(async (ok) => ok && run(async () => { await api.del(`/groups/${encodeURIComponent(open.name)}`); close(); }))}>Delete group</button></p>}
      </Panel>}>
      <Err msg={groups.error ?? users.error ?? (open ? null : err)} />
      {groups.data && <DataTable id="groups" label="Groups" rows={groups.data} rowKey={(g) => g.name} open={open?.name} onOpen={(g) => change({ group: g.name })}
        search={groups.data.length > 5 ? { label: "Search groups", text: (g) => g.name + " " + (g.display_name ?? "") + " " + g.description } : undefined}
        toolbar={edit && <form className="row wrap" aria-label="New group" onSubmit={(e) => { e.preventDefault(); run(async () => { await api.post("/groups", { name: ng }); setNg(""); }); }}>
          <input aria-label="Group name" placeholder="New group name" value={ng} onChange={(e) => setNg(e.target.value)} />
          <button disabled={!ng}>Add group</button>
        </form>}
        columns={[
          { id: "name", label: "Group", fixed: true, sort: (g) => g.display_name || g.name, cell: (g) => <><b>{g.display_name || g.name}</b>{g.display_name && g.display_name !== g.name && <span className="muted small"> {g.name}</span>} {from(g) && <Badge kind="sel">{from(g)}</Badge>}</> },
          { id: "members", label: "Members", num: true, sort: (g) => members(g).length, cell: (g) => members(g).length },
          { id: "rules", label: "Rules", num: true, sort: (g) => used(g).length, cell: (g) => used(g).length },
          { id: "description", label: "Description", off: true, sort: (g) => g.description, cell: (g) => g.description },
        ]}
        empty={<Empty title="No groups yet">A group gathers users, so one rule can grant access to all of their devices.</Empty>} />}
    </Page>
  );
}
