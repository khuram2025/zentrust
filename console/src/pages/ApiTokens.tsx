import { useState } from "react";
import { api, ApiToken, when } from "../api";
import { DataTable } from "../table";
import { act, Badge, Err, Page, Secret, useLoad, Empty } from "../ui";

const ROLES = ["auditor", "helpdesk", "policy_admin", "network_admin", "owner"];

export default function ApiTokens({ canEdit }: { canEdit: boolean }) {
  const { data, error, reload } = useLoad(() => api.get<ApiToken[]>("/tokens"));
  const [err, setErr] = useState<string | null>(null);
  const [made, setMade] = useState<string | null>(null);
  const [nt, setNt] = useState({ name: "", role: "auditor", days: 30 });
  const run = act(setErr, reload);
  const dead = (t: ApiToken) => t.revoked_at !== null || t.expires_at < Date.now() / 1000;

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
          <label>Name<input placeholder="terraform" value={nt.name} onChange={(e) => setNt({ ...nt, name: e.target.value })} /></label>
          <label>
            Role
            <select value={nt.role} onChange={(e) => setNt({ ...nt, role: e.target.value })}>
              {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
          </label>
          <label>Valid for (days)<input type="number" min={1} max={365} value={nt.days} onChange={(e) => setNt({ ...nt, days: Number(e.target.value) })} /></label>
          <button disabled={!nt.name}>Create token</button>
        </form>
      )}
      {data && <DataTable id="tokens" label="API tokens" rows={data} rowKey={(t) => t.id} rowClass={(t) => (dead(t) ? "disabled" : undefined)}
        columns={[
          { id: "name", label: "Name", fixed: true, sort: (t) => t.name, cell: (t) => <>{t.name} {t.revoked_at !== null && <Badge kind="revoked">revoked</Badge>}</> },
          { id: "role", label: "Role", sort: (t) => t.role, cell: (t) => t.role },
          { id: "by", label: "Created by", sort: (t) => t.created_by, cell: (t) => t.created_by },
          { id: "used", label: "Last used", sort: (t) => t.last_used_at, cell: (t) => (t.last_used_at ? when(t.last_used_at) : "never") },
          { id: "expires", label: "Expires", sort: (t) => t.expires_at, cell: (t) => when(t.expires_at) },
        ]}
        actions={(t) => canEdit && !dead(t) && <button className="danger" onClick={() => run(() => api.del(`/tokens/${t.id}`))}>Revoke</button>}
        empty={<Empty title="No API tokens yet">Create a token for a script, a CI job or an infrastructure-as-code tool. It has its own role and always expires.</Empty>} />}
    </Page>
  );
}
