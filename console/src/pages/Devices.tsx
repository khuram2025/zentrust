import { useCallback, useState } from "react";
import { api, Device, when } from "../api";
import { act, Badge, Err, FilterGroup, Page, Panel, Search, splitList, useLoad } from "../ui";

interface Grant {
  net: string;
  ports: string[];
  until?: number;
}

interface Access {
  peers: { id: string; name: string; ip: string; outbound: Grant[]; inbound: Grant[] }[];
}

/** One line per grant; the peer's own address is left out as it is implied. */
function grants(gs: Grant[], peerIp: string): string {
  if (gs.length === 0) return "—";
  return gs
    .map((g) => {
      const where = g.net === `${peerIp}/32` ? "" : `${g.net}: `;
      const until = g.until ? ` (until ${new Date(g.until * 1000).toLocaleTimeString()})` : "";
      return `${where}${g.ports.join(", ")}${until}`;
    })
    .join("; ");
}

const STATUS: [string, string, (d: Device) => boolean][] = [
  ["online", "Online", (d) => d.online],
  ["offline", "Offline", (d) => !d.online],
];
const STATE: [string, string, (d: Device) => boolean][] = [
  ["approved", "Approved", (d) => d.state === "approved"],
  ["pending", "Awaiting approval", (d) => d.state === "pending"],
  ["revoked", "Revoked", (d) => d.state === "revoked"],
];
const failing = (d: Device) => [...(d.posture ?? []), ...d.server_posture].some((r) => !r.ok);
const HEALTH: [string, string, (d: Device) => boolean][] = [
  ["quarantined", "In quarantine", (d) => !!d.quarantine],
  ["failing", "Failing a check", failing],
  ["routes", "Routes waiting", (d) => d.advertised_routes.some((r) => !d.approved_routes.includes(r))],
];

type Installer = { version: string; size: number; sha256: string; lab_only: boolean };

function WindowsDownload() {
  const { data, error } = useLoad(() => api.get<Installer | null>("/downloads/windows-x64"));
  if (error) return <span className="small muted">Installer unavailable</span>;
  if (!data) return null;
  return (
    <div className="agent-download">
      <div className="small">
        <div>Windows x64 · MSI {data.version} · {(data.size / 1048576).toFixed(1)} MiB</div>
        {data.lab_only && <strong>Unsigned · Lab use only</strong>}
      </div>
      <a className="button" href="/api/downloads/windows-x64.msi" download
        title={"SHA-256 " + data.sha256}>
        <svg width="17" height="17" viewBox="0 0 20 20" fill="none" stroke="currentColor"
          strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M10 2v10m-4-4 4 4 4-4M3 12v4a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-4" />
        </svg>
        Download Windows agent
      </a>
    </div>
  );
}

export default function Devices({ canEdit, canTag }: { canEdit: boolean; canTag: boolean }) {
  const { data, error, reload } = useLoad(() => api.get<Device[]>("/devices"));
  const [err, setErr] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [open, setOpen] = useState<string | null>(() => new URLSearchParams(location.search).get("device"));
  const [picked, setPicked] = useState<Record<string, string[]>>({});
  const run = act(setErr, reload);
  const close = useCallback(() => setOpen(null), []);

  const groups: [string, typeof STATUS][] = [["Status", STATUS], ["State", STATE], ["Health", HEALTH]];
  const shown = (data ?? []).filter(
    (d) =>
      `${d.name} ${d.user ?? ""} ${d.ip} ${d.tags.join(" ")} ${d.state}`.toLowerCase().includes(filter.toLowerCase()) &&
      groups.every(([g, opts]) => !picked[g]?.length || opts.some(([id, , is]) => picked[g].includes(id) && is(d))),
  );
  const selected = data?.find((d) => d.id === open);

  return (
    <Page
      title="Devices"
      actions={<WindowsDownload />}
      filters={
        <>
          <Search label="Search devices" value={filter} onChange={setFilter} />
          {groups.map(([g, opts]) => (
            <FilterGroup
              key={g}
              title={g}
              options={opts.map(([id, label, is]) => ({ id, label, count: (data ?? []).filter(is).length }))}
              picked={picked[g] ?? []}
              onChange={(p) => setPicked({ ...picked, [g]: p })}
            />
          ))}
        </>
      }
      panel={
        selected && (
          <Panel title={selected.name} sub={<span className="muted">{selected.ip}</span>} onClose={close}>
            <DeviceDetail key={selected.id} d={selected} canEdit={canEdit} canTag={canTag} onChange={reload} />
          </Panel>
        )
      }
    >
      <Err msg={error ?? err} />
      <table>
        <thead>
          <tr><th>Name</th><th>Owner or tags</th><th>Address</th><th>State</th><th>Last seen</th><th /></tr>
        </thead>
        <tbody>
          {shown.map((d) => (
            <tr key={d.id} className={open === d.id ? "on" : ""}>
              <td>
                <span className={d.online ? "dot on" : "dot"} title={d.online ? "online" : "offline"} />
                <button className="link" onClick={() => setOpen(open === d.id ? null : d.id)}>{d.name}</button>
                <div className="muted small">{d.os}</div>
              </td>
              <td>{d.user ?? d.tags.map((t) => <Badge key={t} kind="tag">tag:{t}</Badge>)}</td>
              <td><code>{d.ip}</code></td>
              <td>
                <Badge kind={d.state}>{d.state}</Badge>{" "}
                {d.quarantine && <Badge kind="revoked">quarantined</Badge>}
                {d.advertised_routes.some((r) => !d.approved_routes.includes(r)) && <Badge kind="pending">routes waiting</Badge>}
              </td>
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
          ))}
        </tbody>
      </table>
      {data && shown.length === 0 && (
        <p className="empty">{data.length ? "No devices match these filters." : "No devices yet. Create a setup key or ask a user to enrol."}</p>
      )}
    </Page>
  );
}

function DeviceDetail({ d, canEdit, canTag, onChange }: { d: Device; canEdit: boolean; canTag: boolean; onChange: () => void }) {
  const inventory = useLoad(() => api.get<{os: string; software: {name: string; version: string}[]; collected_at: number} | null>("/devices/" + d.id + "/inventory"), [d.id]);
  const [search, setSearch] = useState("");
  const { data } = useLoad(() => api.get<Access>(`/devices/${d.id}/access`), [d.id, d.quarantine, d.approved_routes.join()]);
  const [reason, setReason] = useState("");
  const [routes, setRoutes] = useState<string[]>(d.approved_routes);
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
      <div className="device-facts">
        {d.dns_name && <span>Name in the mesh: <code>{d.dns_name}</code></span>}
        {d.client_version && <span>Client {d.client_version}</span>}
      </div>

      <h3>Quarantine</h3>
      {d.quarantine && (
        <div className="row wrap">
          <Badge kind="revoked">quarantined</Badge>
          <span>{d.quarantine}</span>
          {canEdit && d.quarantined_by_admin && <button onClick={() => run(() => api.post(`/devices/${d.id}/release`))}>Release</button>}
          {!d.quarantined_by_admin && <span className="muted small">Lifts by itself once the device passes its required checks.</span>}
        </div>
      )}
      {!d.quarantine && <p className="muted">Not quarantined.</p>}
      {canEdit && !d.quarantined_by_admin && (
        <div className="row wrap">
          <input placeholder="reason, e.g. suspected malware" value={reason} onChange={(e) => setReason(e.target.value)} />
          <button className="danger" onClick={() => run(() => api.post(`/devices/${d.id}/quarantine`, { reason }))}>Quarantine</button>
          <span className="muted small">Only rules kept open for quarantined devices apply until you release it.</span>
        </div>
      )}

      {d.os.toLowerCase().includes("windows") && <>
      <h3>Windows inventory</h3>
      <Err msg={inventory.error} />
      {inventory.data ? <>
        <p>{inventory.data.os}</p>
        <p className="muted small">Reported {when(inventory.data.collected_at)} · Updated hourly</p>
        <details>
          <summary>{inventory.data.software.length} machine-wide applications</summary>
          <input aria-label="Search software" placeholder="Find an application" value={search} onChange={e => setSearch(e.target.value)} />
          <div style={{maxHeight: 260, overflow: "auto"}}>
            <table><thead><tr><th>Application</th><th>Version</th></tr></thead>
              <tbody>{inventory.data.software.filter(a => a.name.toLowerCase().includes(search.toLowerCase())).map((a,i) =>
                <tr key={i}><td>{a.name}</td><td>{a.version || "Unknown"}</td></tr>)}</tbody>
            </table>
          </div>
        </details>
      </> : <p className="muted">No Windows inventory reported.</p>}
      </>}
      <h3>Health checks</h3>
      {!d.posture || d.posture.length === 0 ? (
        <p className="muted">No results yet.</p>
      ) : (
        <>
          <table className="compact">
            <thead><tr><th>Check</th><th>Result</th><th>Found</th></tr></thead>
            <tbody>
              {d.posture.map((r) => (
                <tr key={r.name}>
                  <td>{r.name}</td>
                  <td><Badge kind={r.ok ? "approved" : "revoked"}>{r.ok ? "pass" : "fail"}</Badge></td>
                  <td className="small">{r.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
          <p className="muted small">Reported {when(d.posture_at)}</p>
        </>
      )}

      {d.server_posture.length > 0 && (
        <>
          <h3>Checked by the controller</h3>
          <p className="muted small">These do not rely on what the device says about itself.</p>
          <table className="compact">
            <thead><tr><th>Check</th><th>Result</th><th>Found</th></tr></thead>
            <tbody>
              {d.server_posture.map((r) => (
                <tr key={r.name}>
                  <td>{r.name}</td>
                  <td><Badge kind={r.ok ? "approved" : "revoked"}>{r.ok ? "pass" : "fail"}</Badge></td>
                  <td className="small">{r.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}
      {d.signals.length > 0 && (
        <>
          <h3>Reported by other systems</h3>
          <table className="compact">
            <thead><tr><th>Attribute</th><th>Value</th><th>From</th><th>When</th></tr></thead>
            <tbody>
              {d.signals.map((sig) => (
                <tr key={sig.attribute}>
                  <td>{sig.attribute}</td>
                  <td><Badge kind={sig.value ? "approved" : "revoked"}>{sig.value ? "true" : "false"}</Badge></td>
                  <td>{sig.source}</td>
                  <td className="small">{when(sig.at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </>
      )}

      {(d.advertised_routes.length > 0 || d.approved_routes.length > 0) && (
        <>
          <h3>Networks behind this device</h3>
          <p className="muted small">The device offers to route these. Traffic flows only to approved networks that a rule allows.</p>
          <div className="row wrap">
            {[...new Set([...d.advertised_routes, ...d.approved_routes])].map((r) => (
              <label key={r} className="check">
                <input
                  type="checkbox"
                  disabled={!canTag}
                  checked={routes.includes(r)}
                  onChange={(e) => setRoutes(e.target.checked ? [...routes, r] : routes.filter((x) => x !== r))}
                />{" "}
                <code>{r}</code>
                {!d.advertised_routes.includes(r) && <span className="muted small"> (no longer offered)</span>}
              </label>
            ))}
            {canTag && <button onClick={() => run(() => api.put(`/devices/${d.id}/routes`, { approved: routes }))}>Save routes</button>}
          </div>
        </>
      )}

      <h3>What policy allows</h3>
      {data && data.peers.length === 0 && <p className="muted">Nothing. No rule lets this device talk to any other.</p>}
      {data && data.peers.length > 0 && (
        <table className="compact">
          <thead><tr><th>Peer</th><th>This device may open</th><th>Peer may open</th></tr></thead>
          <tbody>
            {data.peers.map((p) => (
              <tr key={p.id}>
                <td>{p.name} <code>{p.ip}</code></td>
                <td>{grants(p.outbound, p.ip)}</td>
                <td>{grants(p.inbound, d.ip)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <p className="muted small">Id {d.id} · enrolled {when(d.created_at)}</p>
    </div>
  );
}
