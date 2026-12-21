import { useState } from "react";
import { api, ApiToken, when } from "../api";
import { act, Badge, Err, Page, Secret, useLoad, Empty, Table } from "../ui";

const ROLES = ["auditor", "helpdesk", "policy_admin", "network_admin", "owner"];

export default function ApiTokens({ canEdit }: { canEdit: boolean }) {
  const { data, error, reload } = useLoad(() => api.get<ApiToken[]>("/tokens"));
  const [err, setErr] = useState<string | null>(null);
  const [made, setMade] = useState<string | null>(null);
  const [nt, setNt] = useState({ name: "", role: "auditor", days: 30 });
  const run = act(setErr, reload);
  const now = Date.now() / 1000;

  return (
    <Page title="API tokens">
      <p className="muted">
        Scripts, CI jobs and infrastructure-as-code tools use a token to call the{" "}
        <a href="/api/openapi.yaml">admin API</a> with <code>Authorization: Bearer</code>. A token has
        its own role, always expires, and stops working if the owner who made it leaves or stops being an owner.
        Changes made with it are in Activity under its name.
      </p>
      <Err msg={error ?? err} />
      {made && <Secret label="The new API token." value={made} onDone={() => setMade(null)} />}
      {canEdit && (
        <form
          className="inline-form"
          onSubmit={(e) => {
            e.preventDefault();
            run(async () => {
              const r = await api.post<{ token: string }>("/tokens", {
                name: nt.name,
                role: nt.role,
                expires_in_days: nt.days,
              });
              setMade(r.token);
              setNt({ name: "", role: "auditor", days: 30 });
            });
          }}
        >
          <input placeholder="name, e.g. terraform" value={nt.name} onChange={(e) => setNt({ ...nt, name: e.target.value })} />
          <label>
            role{" "}
            <select value={nt.role} onChange={(e) => setNt({ ...nt, role: e.target.value })}>
              {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
          </label>
          <label>valid for <input type="number" min={1} max={365} value={nt.days} onChange={(e) => setNt({ ...nt, days: Number(e.target.value) })} /> days</label>
          <button disabled={!nt.name}>Create token</button>
        </form>
      )}
      {!!data?.length && <Table>
        <thead><tr><th>Name</th><th>Role</th><th>Created by</th><th>Last used</th><th>Expires</th><th /></tr></thead>
        <tbody>
          {(data ?? []).map((t) => {
            const dead = t.revoked_at !== null || t.expires_at < now;
            return (
              <tr key={t.id} className={dead ? "disabled" : ""}>
                <td>{t.name} {t.revoked_at !== null && <Badge kind="revoked">revoked</Badge>}</td>
                <td>{t.role}</td>
                <td>{t.created_by}</td>
                <td>{t.last_used_at ? when(t.last_used_at) : "never"}</td>
                <td>{when(t.expires_at)}</td>
                <td className="row-actions">
                  {canEdit && !dead && <button className="danger" onClick={() => run(() => api.del(`/tokens/${t.id}`))}>Revoke</button>}
                </td>
              </tr>
            );
          })}
        </tbody>
      </Table>}
      {data && !data.length && <Empty title="No API tokens yet">Create a token for a script, a CI job or an infrastructure-as-code tool. It has its own role and always expires.</Empty>}
    </Page>
  );
}
