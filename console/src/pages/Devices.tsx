import { Fragment, useState } from "react";
import { api, Device, when } from "../api";
import { act, Badge, Err, Page, splitList, useLoad } from "../ui";

interface Access {
  peers: { id: string; name: string; ip: string; outbound: string[]; inbound: string[] }[];
}

export default function Devices({ canEdit, canTag }: { canEdit: boolean; canTag: boolean }) {
  const { data, error, reload } = useLoad(() => api.get<Device[]>("/devices"));
  const [err, setErr] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [open, setOpen] = useState<string | null>(null);
  const run = act(setErr, reload);

  const shown = (data ?? []).filter((d) =>
    `${d.name} ${d.user ?? ""} ${d.ip} ${d.tags.join(" ")} ${d.state}`.toLowerCase().includes(filter.toLowerCase()),
  );

  return (
    <Page title="Devices" actions={<input placeholder="Filter" value={filter} onChange={(e) => setFilter(e.target.value)} />}>
      <Err msg={error ?? err} />
      <table>
        <thead>
          <tr><th>Name</th><th>Owner or tags</th><th>Address</th><th>State</th><th>Last seen</th><th /></tr>
        </thead>
        <tbody>
          {shown.map((d) => (
            <Fragment key={d.id}>
              <tr>
                <td>
                  <span className={d.online ? "dot on" : "dot"} title={d.online ? "online" : "offline"} />
                  <button className="link" onClick={() => setOpen(open === d.id ? null : d.id)}>{d.name}</button>
                  <div className="muted small">{d.os}</div>
                </td>
                <td>{d.user ?? d.tags.map((t) => <Badge key={t} kind="tag">tag:{t}</Badge>)}</td>
                <td><code>{d.ip}</code></td>
                <td><Badge kind={d.state}>{d.state}</Badge></td>
                <td>{d.online ? "now" : when(d.last_seen)}</td>
                <td className="row-actions">
                  {canEdit && d.state === "pending" && <button onClick={() => run(() => api.post(`/devices/${d.id}/approve`))}>Approve</button>}
                  {canEdit && d.state !== "revoked" && (
                    <button className="danger" onClick={() => confirm(`Revoke ${d.name}? It loses all access at once.`) && run(() => api.post(`/devices/${d.id}/revoke`))}>Revoke</button>
                  )}
                  {canEdit && d.state === "revoked" && (
                    <button className="ghost" onClick={() => run(() => api.del(`/devices/${d.id}`))}>Remove</button>
                  )}
                </td>
              </tr>
              {open === d.id && (
                <tr className="detail">
                  <td colSpan={6}>
                    <DeviceDetail d={d} canEdit={canEdit} canTag={canTag} onChange={reload} />
                  </td>
                </tr>
              )}
            </Fragment>
          ))}
        </tbody>
      </table>
      {data && shown.length === 0 && <p className="muted">No devices yet. Create a setup key or ask a user to enrol.</p>}
    </Page>
  );
}

function DeviceDetail({ d, canEdit, canTag, onChange }: { d: Device; canEdit: boolean; canTag: boolean; onChange: () => void }) {
  const { data } = useLoad(() => api.get<Access>(`/devices/${d.id}/access`), [d.id]);
  const [name, setName] = useState(d.name);
  const [tags, setTags] = useState(d.tags.join(", "));
  const [err, setErr] = useState<string | null>(null);
  const run = act(setErr, onChange);
  return (
    <div className="detail-box">
      {canEdit && (
        <div className="row">
          <label>Name <input value={name} onChange={(e) => setName(e.target.value)} /></label>
          {canTag && <label>Tags <input value={tags} onChange={(e) => setTags(e.target.value)} /></label>}
          <button onClick={() => run(() => api.patch(`/devices/${d.id}`, { name, ...(canTag ? { tags: splitList(tags) } : {}) }))}>Save</button>
        </div>
      )}
      <Err msg={err} />
      <h3>What policy allows</h3>
      {data && data.peers.length === 0 && <p className="muted">Nothing. No rule lets this device talk to any other.</p>}
      {data && data.peers.length > 0 && (
        <table className="compact">
          <thead><tr><th>Peer</th><th>This device may open</th><th>Peer may open</th></tr></thead>
          <tbody>
            {data.peers.map((p) => (
              <tr key={p.id}>
                <td>{p.name} <code>{p.ip}</code></td>
                <td>{p.outbound.join(", ") || "—"}</td>
                <td>{p.inbound.join(", ") || "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p className="muted small">Id {d.id} · enrolled {when(d.created_at)}</p>
    </div>
  );
}
