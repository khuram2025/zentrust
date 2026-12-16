import { useState } from "react";
import { AdminRole, api, GRANTABLE } from "../api";
import { act, Badge, Err, useLoad } from "../ui";

const LABELS: Record<string, string> = {
  view: "view",
  devices: "devices",
  setup_keys: "setup keys",
  users: "users",
  groups: "groups",
  rules: "rules and posture",
  admins: "administrators and settings",
};

/** Role names for a select: built-in ones first, then custom ones. */
export function useRoleNames(version = 0): string[] {
  const { data } = useLoad(() => api.get<AdminRole[]>("/roles"), [version]);
  return (data ?? []).map((r) => r.name);
}

function count(n: number, what: string): string {
  return `${n} ${what}${n === 1 ? "" : "s"}`;
}

export function roleLabel(r: string): string {
  return r.replace(/_/g, " ");
}

/** Built-in and custom administrator roles; owners define custom ones. */
export function AdminRoles({ canEdit, onChange, refresh }: { canEdit: boolean; onChange?: () => void; refresh?: unknown }) {
  const roles = useLoad(() => api.get<AdminRole[]>("/roles"), [refresh]);
  const [err, setErr] = useState<string | null>(null);
  const [nr, setNr] = useState({ name: "", description: "", permissions: [] as string[] });
  const run = act(setErr, () => {
    roles.reload();
    onChange?.();
  });
  const toggle = (list: string[], p: string) => (list.includes(p) ? list.filter((x) => x !== p) : [...list, p]);

  return (
    <section>
      <h2>Administrator roles</h2>
      <p className="muted">
        Every role can view everything. Custom roles add any of the permissions below; managing administrators, settings, updates,
        the network lock and API tokens stays with owners. Changes to a role apply to its holders at once.
      </p>
      <Err msg={roles.error ?? err} />
      <table>
        <thead><tr><th>Role</th><th>May change</th><th>Holders</th><th /></tr></thead>
        <tbody>
          {(roles.data ?? []).map((r) => (
            <tr key={r.name}>
              <td>
                <b>{roleLabel(r.name)}</b> {r.built_in ? <Badge kind="sel">built in</Badge> : <Badge kind="group">custom</Badge>}
                {r.description && <div className="muted small">{r.description}</div>}
              </td>
              <td>
                {r.built_in || !canEdit ? (
                  r.permissions.filter((p) => p !== "view").map((p) => LABELS[p] ?? p).join(", ") || "nothing (view only)"
                ) : (
                  <span className="perm-boxes">
                    {GRANTABLE.map((p) => (
                      <label key={p} className="check">
                        <input
                          type="checkbox"
                          aria-label={`${r.name} ${p}`}
                          checked={r.permissions.includes(p)}
                          onChange={() =>
                            run(() => api.put(`/roles/${encodeURIComponent(r.name)}`, { description: r.description, permissions: toggle(r.permissions, p).filter((x) => x !== "view") }))
                          }
                        />
                        {LABELS[p]}
                      </label>
                    ))}
                  </span>
                )}
              </td>
              <td>{count(r.users, "user")}{r.tokens ? `, ${count(r.tokens, "API token")}` : ""}</td>
              <td className="row-actions">
                {canEdit && !r.built_in && (
                  <button className="danger" disabled={r.users + r.tokens > 0} title={r.users + r.tokens > 0 ? "Give its holders another role first" : ""} onClick={() => confirm(`Delete the role ${r.name}?`) && run(() => api.del(`/roles/${encodeURIComponent(r.name)}`))}>
                    Delete
                  </button>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {canEdit && (
        <form
          className="inline-form"
          onSubmit={(e) => {
            e.preventDefault();
            run(async () => {
              await api.post("/roles", nr);
              setNr({ name: "", description: "", permissions: [] });
            });
          }}
        >
          <input placeholder="role name, e.g. vpn-helpdesk" value={nr.name} onChange={(e) => setNr({ ...nr, name: e.target.value })} />
          <input placeholder="description" value={nr.description} onChange={(e) => setNr({ ...nr, description: e.target.value })} />
          {GRANTABLE.map((p) => (
            <label key={p} className="check">
              <input type="checkbox" aria-label={`new role ${p}`} checked={nr.permissions.includes(p)} onChange={() => setNr({ ...nr, permissions: toggle(nr.permissions, p) })} />
              {LABELS[p]}
            </label>
          ))}
          <button disabled={!nr.name}>Add role</button>
        </form>
      )}
    </section>
  );
}
