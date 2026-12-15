import { useState } from "react";
import { api, Rule } from "../api";
import { act, Badge, Err, Page, splitList, useLoad } from "../ui";

type Draft = { name: string; src: string; dst: string; ports: string; enabled: boolean; position: number };
const empty: Draft = { name: "", src: "", dst: "", ports: "", enabled: true, position: 0 };

function toBody(d: Draft) {
  return { name: d.name, enabled: d.enabled, position: d.position, src: splitList(d.src), dst: splitList(d.dst), ports: splitList(d.ports) };
}

export default function Rules({ canEdit }: { canEdit: boolean }) {
  const { data, error, reload } = useLoad(() => api.get<Rule[]>("/rules"));
  const [err, setErr] = useState<string | null>(null);
  const [draft, setDraft] = useState<Draft>(empty);
  const [editing, setEditing] = useState<string | null>(null);
  const run = act(setErr, () => {
    setDraft(empty);
    setEditing(null);
    reload();
  });

  const edit = (r: Rule) => {
    setEditing(r.id);
    setDraft({ name: r.name, src: r.src.join(", "), dst: r.dst.join(", "), ports: r.ports.join(", "), enabled: r.enabled, position: r.position });
  };

  return (
    <Page title="Access rules">
      <p className="muted">
        Everything is denied unless a rule allows it. A rule lets its sources open connections to its destinations on the listed
        ports; replies flow back automatically. Sources and destinations are <code>*</code>, <code>group:NAME</code>,{" "}
        <code>tag:NAME</code>, <code>user:ID</code> or <code>device:ID</code>. Ports are <code>any</code>, <code>icmp</code>,{" "}
        <code>tcp:22</code>, <code>tcp:8000-8100</code> or <code>udp:53</code>. Changes reach devices within seconds.
      </p>
      <Err msg={error ?? err} />
      {canEdit && (
        <form
          className="rule-form"
          onSubmit={(e) => {
            e.preventDefault();
            run(() => (editing ? api.put(`/rules/${editing}`, toBody(draft)) : api.post("/rules", toBody(draft))));
          }}
        >
          <input placeholder="name, e.g. Engineers to databases" value={draft.name} onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
          <input placeholder="from, e.g. group:eng" value={draft.src} onChange={(e) => setDraft({ ...draft, src: e.target.value })} />
          <input placeholder="to, e.g. tag:db" value={draft.dst} onChange={(e) => setDraft({ ...draft, dst: e.target.value })} />
          <input placeholder="ports, e.g. tcp:5432, icmp" value={draft.ports} onChange={(e) => setDraft({ ...draft, ports: e.target.value })} />
          <label className="check"><input type="checkbox" checked={draft.enabled} onChange={(e) => setDraft({ ...draft, enabled: e.target.checked })} /> enabled</label>
          <button disabled={!draft.name || !draft.src || !draft.dst || !draft.ports}>{editing ? "Save rule" : "Add rule"}</button>
          {editing && <button type="button" className="ghost" onClick={() => { setEditing(null); setDraft(empty); }}>Cancel</button>}
        </form>
      )}
      <table>
        <thead><tr><th>Rule</th><th>From</th><th>To</th><th>Ports</th><th /></tr></thead>
        <tbody>
          {(data ?? []).map((r) => (
            <tr key={r.id} className={r.enabled ? "" : "disabled"}>
              <td>{r.name} {!r.enabled && <Badge kind="revoked">off</Badge>}</td>
              <td>{r.src.map((s) => <Badge key={s} kind="sel">{s}</Badge>)}</td>
              <td>{r.dst.map((s) => <Badge key={s} kind="sel">{s}</Badge>)}</td>
              <td>{r.ports.join(", ")}</td>
              <td className="row-actions">
                {canEdit && (
                  <>
                    <button className="ghost" onClick={() => edit(r)}>Edit</button>
                    <button className="danger" onClick={() => confirm(`Delete rule ${r.name}?`) && run(() => api.del(`/rules/${r.id}`))}>Delete</button>
                  </>
                )}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {data && data.length === 0 && <p className="muted">No rules: no device can reach any other.</p>}
    </Page>
  );
}
