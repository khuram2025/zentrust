import { ReactNode, useEffect, useRef, useState } from "react";
import { api, deadline, Device, PostureCheck, when } from "../api";
import { act, Badge, Err, isPending, PendingNote, Search, splitList, Tabs, useLoad } from "../ui";
import { DeviceHealthPanel } from "./Health";
import { EffectiveRoutes } from "./Routes";
import { DevicePathsPanel } from "./Paths";
import { Icon } from "../icons";
import { useLive } from "../live";
import { navigate as go, useLocation } from "../nav";
import { AccessEnd, accessText } from "./DeviceAccess";
import { DraftPreview } from "./DraftPreview";
import { useSecurity } from "./security";

interface Grant {
  net: string;
  ports: string[];
  until?: number;
}

interface Health {
  name: string;
  scoped: boolean;
  network_id?: string;
  source: string;
  required: boolean;
  /** Failing it takes access away; otherwise it only reports. */
  enforced: boolean;
  /** Fails, and takes access away only from then on. */
  grace_until?: number | null;
  ok: boolean | null;
  detail?: string;
}

interface Access {
  health: Health[] | null;
  networks: Record<string, string> | null;
  peers: { id: string; name: string; ip: string; outbound: Grant[]; inbound: Grant[] }[];
}

/** One line per grant; the peer's own address is left out as it is implied. */
function grants(gs: Grant[], peerIp: string): string {
  if (gs.length === 0) return "—";
  return gs
    .map((g) => {
      const where = g.net === `${peerIp}/32` ? "" : `${g.net}: `;
      const until = g.until ? ` (until ${deadline(g.until)})` : "";
      return `${where}${g.ports.join(", ")}${until}`;
    })
    .join("; ");
}

function controlSource(d: Device) {
  const source = d.control_source;
  switch (source?.kind) {
    case "socket": return <span>Socket · <code>{source.address}</code></span>;
    case "local_proxy": return "Unknown · local connection or cloud tunnel";
    case "stale": return "Unknown · heartbeat overdue";
    case "offline": return "Unknown · offline";
    default: return "Unknown";
  }
}

type DeviceProps = { d: Device; canEdit: boolean; canTag: boolean; onChange: () => void };

function Settings({ d, canEdit, canTag, onChange }: DeviceProps) {
  const [reason, setReason] = useState("");
  const [name, setName] = useState(d.name);
  const [tags, setTags] = useState(d.tags.join(", "));
  const [err, setErr] = useState<string | null>(null);
  const run = act(setErr, onChange);
  return (
    <div className="stack">
      {canEdit && (
        <div className="row wrap">
          <label>Name <input value={name} onChange={(e) => setName(e.target.value)} /></label>
          {canTag && <label>Tags <input value={tags} onChange={(e) => setTags(e.target.value)} /></label>}
          <button onClick={() => run(() => api.patch(`/devices/${d.id}`, { name, ...(canTag ? { tags: splitList(tags) } : {}) }))}>Save</button>
        </div>
      )}
      <Err msg={err} />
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
      {canEdit && !d.quarantine && (
        <DraftPreview scenario={{ kind: "quarantine", device: d.id }} />
      )}
      <AccessEnd d={d} canEdit={canEdit} onChange={onChange} />
    </div>
  );
}

function Connections({ d, data, canTag, onChange }: DeviceProps & { data: Access }) {
  const [routes, setRoutes] = useState<string[]>(d.approved_routes);
  const [pending, setPending] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const run = act(setErr, onChange);
  return (
    <div className="stack">
      <Err msg={err} />
      <h3>Approved networks</h3>
      {!Object.keys(data.networks ?? {}).length && <p>No approved memberships.</p>}
      {Object.entries(data.networks ?? {}).map(([id, label]) =>
        <p key={id}><a href={"/networks?id=" + id}>{label}</a> · <code>{id}</code></p>)}
      {(d.advertised_routes.length > 0 || d.approved_routes.length > 0) && (
        <>
          <h3>Networks behind this device</h3>
          <PendingNote show={pending} />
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
            {canTag && <button onClick={() => run(async () => {
              const result = await api.put(`/devices/${d.id}/routes`, { approved: routes });
              setPending(isPending(result));
              if (isPending(result)) setRoutes(d.approved_routes);
            })}>Save routes</button>}
          </div>
        </>
      )}

      <h3>What the firewall rules allow</h3>
      {data && data.peers.length === 0 && <p className="muted">Nothing. No firewall rule lets this device talk to any other.</p>}
      {data && data.peers.length > 0 && (
        <table className="compact">
          <thead><tr><th>Peer</th><th>This device may open</th><th>Peer may open</th></tr></thead>
          <tbody>
            {data.peers.map((p) => (
              <tr key={p.id}>
                <td><a href={"/devices?device=" + p.id}>{p.name}</a> <code>{p.ip}</code></td>
                <td>{grants(p.outbound, p.ip)}</td>
                <td>{grants(p.inbound, d.ip)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  );
}

/** What to do about a failed check, in one sentence. */
function advice(c?: PostureCheck) {
  const s = c?.spec;
  switch (s?.kind) {
    case "software": return "Install or update " + s.name + (s.min ? " to " + s.min + " or later" : "") + " using the approved installer.";
    case "defender": return "Verify the Defender service, antivirus and real-time protection are running.";
    case "os_version": return "Apply OS updates to meet " + [s.min_windows_build && ("Windows build " + s.min_windows_build), s.min_linux_kernel && ("kernel " + s.min_linux_kernel), s.min_macos && ("macOS " + s.min_macos)].filter(Boolean).join(" / ") + ".";
    case "client_version": return "Upgrade the client to " + s.min + " or later.";
    case "firewall": return "Restore the host firewall using the approved configuration.";
    case "external": return "Request a fresh signal from the device management system.";
    case "source_network": return "Connect directly from an approved network. A cloud tunnel hides the source address.";
    default: return "Review the check requirement and correct the device configuration.";
  }
}

/** The device's check results with what to do next, and an on-demand recheck by the client. */
function HealthChecks({ d, checks, networks, canEdit, canRule, reload, tools }: {
  d: Device; checks: Health[]; networks: Record<string, string>; canEdit: boolean; canRule: boolean; reload: () => void; tools: ReactNode;
}) {
  const security = useSecurity(4000);
  const specs = useLoad(() => api.get<PostureCheck[]>("/posture-checks"));
  const n = security.devices.find((x) => x.id === d.id);
  const time = security.data?.at ?? 0;
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [request, setRequest] = useState("");
  const o = n?.observation;
  const pending = !!o?.pending && time - o.pending[1] < 90;
  const completed = o?.completed;
  const available = !!n?.online && !!o?.at && n.health.some((c) => c.source === "Agent");
  const cooldown = !!completed && time - completed[1] < 10;
  async function recheck() {
    setBusy(true); setError(null);
    try {
      const r = await api.post<{ request: string }>("/security/recheck/" + d.id);
      setRequest(r.request); security.reload(); reload();
    } catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }
  return <>
    <div className="line"><h2>Health checks · {checks.filter((c) => c.ok).length} of {checks.length} passed</h2>
      <div className="row wrap">
        {canEdit && <button onClick={recheck} disabled={!available || busy || pending || cooldown}>{busy || pending ? "Checking…" : "Recheck now"}</button>}
        <a href="/policy?tab=health">Manage checks</a></div></div>
    <Err msg={error || security.error || specs.error} />
    <p className="muted" role="status">{pending ? "Waiting for the client to report." : request && completed?.[0] === request ? "Recheck complete · " + when(completed[1])
      : request ? "No answer yet. Try again after 90 seconds." : completed ? "Last recheck · " + when(completed[1]) : "Last client report · " + stamp(d.posture_at)}</p>
    {n && !available && <p className="muted small">An immediate recheck needs an online client, version 0.0.29 or later, with checks that apply to it.</p>}
    {tools}
    {!checks.length ? <p>No applicable checks reported.</p> : <div className="table-wrap"><table>
      <thead><tr><th>Check</th><th>Result</th><th>Evidence</th><th>Next action</th>{canRule && <th />}</tr></thead>
      <tbody>{checks.map((c) => <tr key={c.name}>
        <td><a href={"/policy?tab=health&q=" + encodeURIComponent(c.name)}>{c.name}</a>
          <div className="muted small">{c.required ? "Required" : c.grace_until ? "Limits access from " + when(c.grace_until) : c.enforced ? "Limits access" : "Report only"} · {c.source} · {c.scoped ? "This device" : c.network_id ? (networks[c.network_id] || "Network") : "Shared"}</div></td>
        <td><Badge kind={c.ok == null ? "pending" : c.ok ? "approved" : c.enforced && !c.grace_until ? "revoked" : "pending"}>{c.ok == null ? "Awaiting report" : c.ok ? "Passed" : "Failed"}</Badge></td>
        <td>{c.detail || "No fresh evidence"}</td>
        <td>{c.ok ? "None" : advice(specs.data?.find((s) => s.name === c.name))}</td>
        {canRule && <td><a href={"/policy?" + (c.network_id ? "network=" + c.network_id : "device=" + d.id) + "&check=" + encodeURIComponent(c.name)}>Create firewall rule</a></td>}
      </tr>)}</tbody></table></div>}
    <p className="muted small">Clients 0.0.29 and later retry failed checks within about a minute. A fresh pass restores eligible access once every requirement is met; a quarantine set by an administrator stays until it is released.
      {" "}<a href={"/monitor?tab=activity&q=" + d.id}>Review activity</a> · <a href={"/monitor?tab=connections&device=" + d.id}>See its connections</a></p>
  </>;
}

function Signals({d}: {d: Device}) {
  return <>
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

  </>;
}

type Software = { name: string; version: string; publisher?: string; installed_on?: string };
interface Profile {
  hostname?: string;
  caption?: string;
  architecture?: string;
  build?: number;
  revision?: number;
  model?: string;
  manufacturer?: string;
  processor?: string;
  processors?: number;
  memory_total?: number;
  memory_free?: number;
  disk_total?: number;
  disk_free?: number;
  last_boot?: number;
}
type Inventory = { os: string; software: Software[]; profile?: Profile; collected_at: number };
type Target = { kind: "client_version" | "os_version" | "software"; name: string; version: string };
const dotted = /^\d{1,6}(\.\d{1,6}){0,3}$/;
const stamp = (t?: number | null) => t ? new Date(t * 1000).toLocaleString() : "Not reported";

function CheckDialog({ d, target, close, saved }: {
  d: Device; target: Target; close: () => void; saved: (pending: boolean) => void;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [min, setMin] = useState(dotted.test(target.version) ? target.version : "");
  const [required, setRequired] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState(() => (target.name.toLowerCase().replace(/[^a-z0-9]+/g,"-").slice(0,48) + "-" + d.id.slice(0,8)));
  const windows = target.kind === "os_version";
  const app = target.kind === "software";
  useEffect(() => {
    const el = dialog.current!;
    el.showModal();
    return () => el.close();
  }, []);
  async function submit() {
    if (busy) return;
    setBusy(true);
    setError(null);
    const check: PostureCheck = {
      device_id: d.id, name, required, description: target.name.slice(0,200),
      platforms: app || windows ? ["windows"] : [],
      spec: app ? { kind: "software", name: target.name, min: min || null }
        : windows ? { kind: "os_version", min_windows_build: Number(min) }
        : { kind: "client_version", min }
    };
    try {
      saved(isPending(await api.post("/posture-checks", check)));
    } catch (e) {
      setError((e as Error).message);
      setBusy(false);
    }
  }
  return <dialog ref={dialog} className="modal" aria-labelledby="check-heading"
    onCancel={e => { e.preventDefault(); if (!busy) close(); }}>
    <form onSubmit={e => { e.preventDefault(); void submit(); }}>
      <h2 id="check-heading">Create health check</h2>
      <div className="note line"><Icon name="posture" size={24} />
        <div><strong>{target.name}</strong><div>{target.version || "Version unknown"} · {d.name} only</div></div>
      </div>
      <label>Check name<input required maxLength={64} pattern="[a-zA-Z0-9._\-]+" value={name}
        onChange={e => setName(e.target.value)} /></label>
      <label>{windows ? "Minimum Windows build" : "Minimum version"}
        <input required={!app} value={min} onChange={e => setMin(e.target.value)}
          pattern={windows ? "[1-9][0-9]{0,5}" : dotted.source} placeholder={app ? "Any installed version" : "1.2.3"} />
      </label>
      {app && <div className="muted">Leave the version blank to check for installation only.</div>}
      <label className="check"><input type="checkbox" checked={required} onChange={e => setRequired(e.target.checked)} />
        Quarantine this device if the check fails</label>
      <div className={required ? "error" : "muted"}>{required
        ? "Access may stop immediately until the client reports a pass."
        : "This check reports health. Add it to a firewall rule to restrict connections."}</div>
      <Err msg={error} />
      <footer><button type="button" className="ghost" onClick={close} disabled={busy}>Cancel</button>
        <button disabled={busy}>{busy ? "Saving…" : "Save check"}</button></footer>
    </form>
  </dialog>;
}

function Meter({title, total, free}: {title: string; total?: number; free?: number}) {
  if (!total || free == null || free > total) return null;
  const used = total - free;
  const gb = (v: number) => (v / 1073741824).toFixed(1);
  return <div className="meter">
    <div><strong>{title}</strong><span>{Math.round(100 * used / total)}%</span></div>
    <progress aria-label={title} max={total} value={used} />
    <div className="muted">{gb(used)} of {gb(total)} GiB used</div>
  </div>;
}

function Facts({rows}: {rows: [string, ReactNode][]}) {
  return <dl>{rows.map(([name, value]) => <div key={name}><dt>{name}</dt><dd>{value || "—"}</dd></div>)}</dl>;
}

function SoftwareTable({apps, create}: {apps: Software[]; create?: (target: Target) => void}) {
  const [search,setSearch] = useState("");
  const [order,setOrder] = useState<keyof Software>("name");
  const [desc,setDesc] = useState(false);
  const [page,setPage] = useState(0);
  const size = 20;
  const shown = apps.filter(a => [a.name,a.version,a.publisher,a.installed_on].join(" ").toLowerCase()
    .includes(search.trim().toLowerCase())).sort((a,b) =>
    (a[order] || "").localeCompare(b[order] || "",undefined,{numeric:true}) * (desc ? -1 : 1));
  const offset = Math.min(page, Math.max(0,Math.ceil(shown.length/size)-1)) * size;
  const cols: [keyof Software,string][] = [["name","Application"],["version","Version"],["publisher","Publisher"],["installed_on","Installed"]];
  return <>
    <div className="line"><h2>Software inventory</h2>
      <Search label="Search software" value={search} onChange={v => {setSearch(v); setPage(0);}} /></div>
    <p className="muted">{shown.length} of {apps.length} machine-wide Windows applications</p>
    <div className="table-wrap"><table><thead><tr>
      {cols.map(([key,title]) => <th key={key} aria-sort={order !== key ? "none" : desc ? "descending" : "ascending"}>
        <button className="link" onClick={() => {setOrder(key); setDesc(order === key && !desc); setPage(0);}}>
          {title}{order === key && (desc ? " ↓" : " ↑")}</button></th>)}
      {create && <th>Health check</th>}</tr></thead>
      <tbody>{shown.slice(offset,offset+size).map(a => <tr key={JSON.stringify([a.name,a.version])}>
        <td><strong>{a.name}</strong></td><td className="version">{a.version || "Unknown"}</td>
        <td>{a.publisher || "—"}</td><td>{a.installed_on || "—"}</td>
        {create && <td><button className="link" onClick={() => create({...a,kind:"software"})}>Create check</button></td>}
      </tr>)}</tbody>
    </table></div>
    {!shown.length && <p className="empty">{apps.length ? "No matching applications." : "No applications reported."}</p>}
    {shown.length > size && <div className="line">
      <button className="ghost" disabled={!offset} onClick={() => setPage(offset/size-1)}>Previous</button>
      {offset+1}–{Math.min(offset+size,shown.length)} of {shown.length}
      <button className="ghost" disabled={offset+size >= shown.length} onClick={() => setPage(offset/size+1)}>Next</button>
    </div>}
  </>;
}

function Machine({windows}: {windows: boolean}) {
  return <svg width="112" height="82" viewBox="0 0 112 82" aria-hidden="true">
    <defs>
      <linearGradient id="edge" x2="0" y2="1"><stop stopColor="#ecf1f5"/><stop offset="1" stopColor="#bac5d1"/></linearGradient>
      <linearGradient id="screen" x2="1" y2="1"><stop stopColor="#7ec3ff"/><stop offset="1" stopColor="#1549ae"/></linearGradient>
    </defs>
    <ellipse cx="56" cy="75" rx="49" ry="3" fill="#e8ecf2"/>
    <path d="M39 57h16l2 14h10v3H27v-3h10z" fill="url(#edge)"/>
    <rect x="3" y="9" width="88" height="53" rx="4" fill="#3d4959"/>
    <rect x="6" y="12" width="82" height="47" rx="2" fill="url(#screen)"/>
    <path d="M6 51Q41 12 88 21V12H6Z" fill="#fff" opacity=".13"/>
    {windows ? <path fill="white" d="M36 25h9v9h-9zm11 0h9v9h-9zM36 36h9v9h-9zm11 0h9v9h-9z"/> :
      <path stroke="white" strokeWidth="2" fill="none" d="m35 29 6 6-6 6m9 0h12"/>}
    <rect x="78" y="22" width="28" height="53" rx="4" fill="url(#edge)" stroke="#acb7c0"/>
    {[27,38,49].map(y => <g key={y}><rect x="82" y={y} width="20" height="8" rx="1.5" fill="#445062"/>
      <circle cx="98" cy={y+4} r="1.2" fill="#95efce"/></g>)}
    <circle cx="92" cy="67" r="2.5" stroke="#738294" fill="#e3eaf3"/>
  </svg>;
}

const tabs = [
  ["overview","Overview","overview"],["software","Software","changes"],["health","Health","posture"],
  ["access","Network access","networks"],["settings","Settings","settings"]
];
export default function DeviceDetail(props: DeviceProps & {canRule: boolean; error: string | null}) {
  const {d,canRule,onChange} = props;
  const linked = useLocation().params.get("tab");
  const tab = tabs.find(([id]) => id === linked)?.[0] ?? "overview";
  const [target,setTarget] = useState<Target | null>(null);
  const [pending,setPending] = useState(false);
  const [notice,setNotice] = useState("");
  const [copied,setCopied] = useState("");
  const page = useRef<HTMLDivElement>(null);
  const path = "/devices/" + d.id;
  const inventory = useLoad(() => api.get<Inventory | null>(path + "/inventory"), [path]);
  const access = useLoad(() => api.get<Access>(path + "/access"), [path,d.quarantine,d.approved_routes.join()]);
  const link = (id: string) => "/devices?device=" + d.id + (id === "overview" ? "" : "&tab=" + id);
  function navigate(id: string) {
    if (tab !== id) go(link(id));
    if (page.current) page.current.scrollTop = 0;
  }
  function refresh() {
    onChange();
    inventory.reload();
    access.reload();
  }
  useEffect(() => {
    const id = window.setInterval(() => {
      if (!document.hidden) {
        onChange();
        access.reload();
        if (tab === "overview" || tab === "software") inventory.reload();
      }
    }, tab === "health" ? 8000 : 60000);
    return () => window.clearInterval(id);
  }, [onChange,access.reload,inventory.reload,tab]);
  useLive(["device_online", "device_offline", "approval_pending", "health_changed", "policy_changed"], refresh);
  const inv = inventory.data;
  const p = inv?.profile ?? {};
  const win = /windows/i.test(d.os);
  const checks = access.data?.health ?? [];
  const passed = checks.filter(c => c.ok).length;
  const failures = checks.filter(c => c.ok === false && c.enforced && !c.grace_until).length;
  const networks = Object.values(access.data?.networks ?? {});
  const editable = canRule && d.state === "approved";
  const build = p.build ? [p.build,p.revision].filter(v => v != null).join(".") : undefined;
  const os = p.caption || inv?.os || d.os;
  const osCheck = editable && win && <button className="link" onClick={() => setTarget({
    kind:"os_version",name:"Windows build",version:String(p.build || "")
  })}>Check OS build</button>;
  const agentCheck = editable && <button className="link" onClick={() => setTarget({
    kind:"client_version",name:"ZenTrust client",version:d.client_version
  })}>Check client version</button>;
  return <div className="view"><div ref={page} className="page device-detail">
    <header className="line device-top">
      <div><a href="/devices">Devices</a><span aria-hidden="true"> / </span><strong>{d.name}</strong></div>
    </header>
    <Err msg={props.error || inventory.error || access.error} />
    {d.quarantine && <p className="error">Quarantined · {d.quarantine}</p>}
    {d.access_ended && <p className="error">Access ended {when(d.access_until)} · It reaches nothing until it is renewed. <a href={link("settings")}>Renew</a></p>}
    <div className="device-grid">
      <aside className="card device-profile">
        <div className="device-identity"><Machine windows={win} />
          <h1>{d.name}</h1><div>{os}</div>
          <div className="device-status"><span className={d.online ? "dot on":"dot"} />{d.online ? "Online" : "Offline"}
            <Badge kind={d.state}>{d.state}</Badge></div>
        </div>
        <Facts rows={[
          ["Network IP",<code>{d.ip}</code>],["DNS name",d.dns_name],["Client",d.client_version],
          ["Control source",controlSource(d)],
          ["Last seen",d.online ? "Now" : when(d.last_seen)],["Owner",d.user],["Tags",d.tags.join(", ")],
          ["Networks",networks.join(", ")],["Access",accessText(d)],["Enrolled",new Date(d.created_at*1000).toLocaleDateString()]
        ]} />
        <details><summary>Device ID</summary><code>{d.id}</code>
          <button className="link" onClick={async () => {
            try {await navigator.clipboard.writeText(d.id); setCopied("Copied");}
            catch {setCopied("Select the ID to copy");}
          }}>{copied || "Copy ID"}</button></details>
      </aside>
      <section className="stack">
        <Tabs label="Device sections" current={tab} select={navigate} tabs={tabs.map(([id,label]) => [id, <>{label}
          {id === "software" && inv && <small className="count plain">{inv.software.length}</small>}
          {id === "health" && !!failures && <small className="count">{failures}</small>}</>])} />
        <PendingNote show={pending} />
        {notice && <div role="status" className="note">{notice}</div>}
        {tab === "overview" && <>
          <div className="card device-summary">
            {[
              ["health","Health checks",checks.length ? passed + " of " + checks.length + " passed" : "No checks","posture"],
              ["software","Applications",inv ? String(inv.software.length) : "No report","changes"],
              ["access","Allowed peers",String(access.data?.peers.length ?? "—"),"networks"]
            ].map(([id,title,value,icon]) => <button key={id} className="ghost" onClick={() => navigate(id)}>
              <Icon name={icon} size={21}/><span>{title}<strong className={id === "health" && failures ? "bad" : ""}>{value}</strong></span>
            </button>)}
          </div>
          <div className="card">
            <div className="line"><h2>Operating system</h2>{osCheck}</div>
            <Facts rows={[
              ["Edition",os],["Host name",p.hostname],["Architecture",p.architecture],
              ...(win ? [["Windows build",build] as [string,ReactNode]] : []),
              ["Last boot",stamp(p.last_boot)],["ZenTrust client",<>{d.client_version || "Unknown"} {agentCheck}</>]
            ]} />
          </div>
          {p.model || p.processor || p.memory_total || p.disk_total ? <div className="card">
            <h2>Hardware</h2>
            <Facts rows={[["Manufacturer",p.manufacturer],["Model",p.model],["Processor",p.processor],["Logical processors",p.processors]]} />
            <div className="meters"><Meter title="Memory" total={p.memory_total} free={p.memory_free}/>
              <Meter title="System drive" total={p.disk_total} free={p.disk_free}/></div>
          </div> : <div className="card">Hardware details require a Windows client running 0.0.26 or later.</div>}
        </>}
        {tab === "software" && <div className="card">
          {inv ? <SoftwareTable apps={inv.software} create={editable && win ? setTarget : undefined}/> :
            <><h2>Software inventory</h2><p>{win ? "No inventory reported yet. The Windows client reports at startup and hourly." :
              "Application inventory is currently available on Windows."}</p></>}
        </div>}
        {(tab === "overview" || tab === "software") && inv && <div className="caveat">
          Inventory reported {stamp(inv.collected_at)} · Updated hourly
          {Date.now()/1000 - inv.collected_at > 7200 && <strong className="bad"> · Report overdue</strong>}
        </div>}
        {tab === "health" && <div className="card"><DeviceHealthPanel id={d.id} /></div>}
        {tab === "health" && <div className="card">
          <HealthChecks d={d} checks={checks} networks={access.data?.networks ?? {}} canEdit={props.canEdit} canRule={editable}
            reload={refresh} tools={editable && <div className="row wrap">{osCheck}{agentCheck}
              {win && <button className="link" onClick={() => navigate("software")}>Check installed software</button>}</div>} />
          <Signals d={d}/>
        </div>}
        {tab === "access" && access.data && <div className="card table-wrap"><Connections {...props} data={access.data}/></div>}
        {tab === "access" && <div className="card table-wrap"><DevicePathsPanel id={d.id} /></div>}
        {tab === "access" && <div className="card table-wrap"><EffectiveRoutes id={d.id} /></div>}
        {tab === "settings" && <div className="card"><h2>Device settings</h2><Settings {...props}/></div>}
      </section>
    </div>
    {target && <CheckDialog d={d} target={target} close={() => setTarget(null)} saved={isPending => {
      setTarget(null);setPending(isPending);setNotice(isPending ? "" : "Check saved. Results refresh automatically.");
      navigate("health");refresh();
    }}/>}
  </div></div>;
}
