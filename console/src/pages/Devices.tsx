import { compareVersions, newestKnown, requestUpdate, status, UpdateSummary, type Client, type UpdateFeed } from "./Updates";
import { ReactNode, useState, useEffect, useRef } from "react";
import { api, Device, when } from "../api";
import { act, Badge, confirmAction, Err, FilterGroup, Page, Search, useLoad, Empty } from "../ui";

import DeviceDetail from "./DeviceDetail";
import { useLocation } from "../nav";
import { useLive } from "../live";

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
// cut off, limited by a check it fails, or waiting for approval; a check that only reports needs no one
const attention = (d: Device) => d.state !== "revoked" && (!!d.quarantine || !!d.limited_by.length || d.state === "pending");
const HEALTH: [string, string, (d: Device) => boolean][] = [
  ["attention", "Needs attention", attention],
  ["quarantined", "In quarantine", (d) => !!d.quarantine],
  ["limited", "Limited by a check", (d) => !!d.limited_by.length],
  ["failing", "Failing a check", failing],
  ["routes", "Routes waiting", (d) => d.advertised_routes.some((r) => !d.approved_routes.includes(r))],
];

/** Rarely needed, consequential row actions, kept apart from everyday ones until asked for. */
function RowMenu({ label, children }: { label: string; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  const box = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const away = (e: Event) => { if (!box.current?.contains(e.target as Node)) setOpen(false); };
    const key = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    document.addEventListener("mousedown", away);
    document.addEventListener("focusin", away);
    document.addEventListener("keydown", key);
    return () => {
      document.removeEventListener("mousedown", away);
      document.removeEventListener("focusin", away);
      document.removeEventListener("keydown", key);
    };
  }, [open]);
  return (
    <div className="row-menu" ref={box}>
      <button type="button" className="ghost" aria-label={label} title={label} aria-expanded={open} onClick={() => setOpen(!open)}>⋯</button>
      {open && <div className="row-menu-list" onClick={() => setOpen(false)}>{children}</div>}
    </div>
  );
}

type Installer = { version: string; size: number; sha256: string; lab_only: boolean };

/** The controller's own copy of the Windows client, or the public download where there is none to offer. */
export function WindowsDownload() {
  const { data } = useLoad(() => api.get<Installer | null>("/downloads/windows-x64"));
  if (!data) return <a className="button" href="https://zentryc.com/ota/zentrust/downloads/windows/">Download Windows Connect</a>;
  return (
    <div className="agent-download">
      <div className="small">
        <div>Windows x64 · MSI {data.version} · {(data.size / 1048576).toFixed(1)} MiB</div>
        {data.lab_only && <strong>Private lab release · Managed enrollment required</strong>}
      </div>
      <a className="button" href="/api/downloads/windows-x64.msi" download
        title={"SHA-256 " + data.sha256}>
        <svg width="17" height="17" viewBox="0 0 20 20" fill="none" stroke="currentColor"
          strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
          <path d="M10 2v10m-4-4 4 4 4-4M3 12v4a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1v-4" />
        </svg>
        Download Windows Connect
      </a>
    </div>
  );
}

export default function Devices({ canEdit, canTag, canRule, canUpdate }: { canUpdate: boolean; canRule: boolean; canEdit: boolean; canTag: boolean }) {
  const { data, error, reload } = useLoad(() => api.get<Device[]>("/devices"));
  const [err, setErr] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const { params } = useLocation();
  const open = params.get("device");
  // ?attention=1 opens the list filtered to the devices that need attention
  const wanted = params.get("attention") === "1";
  const [picked, setPicked] = useState<Record<string, string[]>>(() => (wanted ? { Health: ["attention"] } : {}) as Record<string, string[]>);
  useEffect(() => { if (wanted) setPicked((p) => ({ ...p, Health: ["attention"] })); }, [wanted]);
  const feed = useLoad(() => api.get<UpdateFeed>("/updates"));
  const [sending,send] = useState("");
  const [chosen,choose] = useState<string[]>([]);
  const [requests,setRequests] = useState<Record<string,{version:string;at:number}>>({});
  const clients = new Map(feed.data?.clients.map(c=>[c.id,c]));
  const run = act(setErr, () => {reload();feed.reload();});
  // devices coming online, asking to join or changing health refresh the list; every 5 s while the stream is down
  useLive(open ? [] : ["device_online","device_offline","approval_pending","health_changed","policy_changed"], ()=>{reload();feed.reload();}, open ? 0 : 5000);
  async function request(c:Client){
    if(!await confirmAction({title:"Update "+c.name+"?",body:"The device updates from zentryc.com. A new release may briefly disconnect it.",action:"Update"}))return;
    send(c.id);
    try {
      await run(async()=>{
        await requestUpdate(c.id);
        setRequests(old=>({...old,[c.id]:{version:c.version,at:Date.now()}}));
      });
    } finally {send("");}
  }
  const newest = newestKnown(feed.data);
  // running the newest version known here, or told so by the release portal
  const isNewest = (c: Client) => c.version === newest && (c.connection?.last?.status === "current" || (feed.data?.clients ?? []).some(o => compareVersions(o.version, newest) < 0));
  // several devices with the same name: the list says so and shows the DNS name that tells them apart
  const names = new Map<string, number>();
  for (const d of data ?? []) if (d.state !== "revoked") names.set(d.name.toLowerCase(), (names.get(d.name.toLowerCase()) ?? 0) + 1);
  // online Windows clients that can take an update request now
  const updatable = (d:Device) => {
    const c = clients.get(d.id), last = c?.connection?.last;
    return !!c && d.state==="approved" && d.online && !!c.connection?.enabled && !(last && Date.now()/1000-last.at<60);
  };
  async function requestSelected(){
    const targets = (data ?? []).filter(d => chosen.includes(d.id) && updatable(d)).map(d => clients.get(d.id)!);
    if(!targets.length || !await confirmAction({title:"Update "+targets.length+(targets.length===1?" device?":" devices?"),
      body:targets.map(c=>c.name).join(", ")+". Each device updates from zentryc.com. A new release may briefly disconnect it.",action:"Update"}))return;
    send("selected");
    try {
      await run(async()=>{
        for (const c of targets) {
          await requestUpdate(c.id);
          setRequests(old=>({...old,[c.id]:{version:c.version,at:Date.now()}}));
        }
        choose([]);
      });
    } finally {send("");}
  }
  function updateStatus(d:Device,c?:Client){
    const last=requests[d.id];
    if(last && Date.now()-last.at<300000){
      if(d.online && d.client_version && d.client_version!==last.version)return "Updated to "+d.client_version;
      if(!d.online)return "Waiting for reconnection";
      if(!c?.connection?.last && Date.now()-last.at<15000)return "Request sent";
    }
    const now = c?.connection ? status(c) : "";
    return now === "Ready" ? "" : now;
  }


  const groups: [string, typeof STATUS][] = [["Status", STATUS], ["State", STATE], ["Health", HEALTH]];
  const shown = (data ?? []).filter(
    (d) =>
      `${d.name} ${d.user ?? ""} ${d.ip} ${d.tags.join(" ")} ${d.state} ${d.client_version}`.toLowerCase().includes(filter.toLowerCase()) &&
      groups.every(([g, opts]) => !picked[g]?.length || opts.some(([id, , is]) => picked[g].includes(id) && is(d))),
  );
  const selected = data?.find((d) => d.id === open);
  if (open) {
    if (!selected) return <Page title="Device"><a href="/devices">All devices</a>
      <Err msg={error} />{!error && <p>{data ? "Device not found." : "Loading device…"}</p>}</Page>;
    return <DeviceDetail key={selected.id} d={selected} canEdit={canEdit} canTag={canTag}
      canRule={canRule} onChange={reload} error={error} />;
  }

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
    >
      <Err msg={error ?? err ?? feed.error} />
      {canUpdate && <div className="row wrap device-bulk">
        <button disabled={!chosen.some(id => shown.some(d => d.id === id && updatable(d))) || !!sending} onClick={requestSelected}>
          {sending==="selected" ? "Sending…" : "Update selected" + (chosen.length ? " (" + chosen.length + ")" : "")}</button>
        <span className="muted small">Select online Windows clients to update them from Zentryc together.</span>
      </div>}
      {(!data || shown.length > 0) && <div className="sec-scroll"><table>
        <thead>
          <tr>{canUpdate && <th aria-label="Select for update" />}<th>Name</th><th>Version</th><th>Status</th><th>Owner or tags</th><th>Address</th><th>State</th><th>Last seen</th><th style={{textAlign:"right"}}>Actions</th></tr>
        </thead>
        <tbody>
          {shown.map((d) => {
            const client=clients.get(d.id);
            const last=client?.connection?.last;
            const label=updateStatus(d,client);
            return (
            <tr key={d.id}>
              {canUpdate && <td>{updatable(d) && <input type="checkbox" aria-label={"Select " + d.name + " for update"} checked={chosen.includes(d.id)}
                onChange={e => choose(e.target.checked ? [...chosen, d.id] : chosen.filter(x => x !== d.id))} />}</td>}
              <td>

                <a href={"/devices?device=" + d.id}>{d.name}</a>
                {(names.get(d.name.toLowerCase()) ?? 0) > 1 && d.state !== "revoked" && <> <span title="Another device has the same name. Rename one on its Settings tab."><Badge kind="pending">duplicate name</Badge></span>
                  {d.dns_name && <div className="small"><code>{d.dns_name}</code></div>}</>}
                <div className="muted small">{d.os}</div>
              </td>
              <td><code>{d.client_version || "—"}</code>
                {label && <div role="status" className="small muted" style={{maxWidth:180}}>{label}{last && " · requested " + when(last.at)}</div>}
              </td>
              <td style={{whiteSpace:"nowrap"}}><span className={d.online?"dot on":"dot"} />{d.online?"Online":"Offline"}</td>
              <td>{d.user ?? d.tags.map((t) => <Badge key={t} kind="tag">tag:{t}</Badge>)}</td>
              <td><code>{d.ip}</code></td>
              <td>
                <Badge kind={d.state}>{d.state}</Badge>{" "}
                {d.quarantine && <Badge kind="revoked">quarantined</Badge>}
                {!d.quarantine && !!d.limited_by.length && <span title={"Fails " + d.limited_by.join(", ")}><Badge kind="revoked">limited access</Badge></span>}
                {d.advertised_routes.some((r) => !d.approved_routes.includes(r)) && <Badge kind="pending">routes waiting</Badge>}
              </td>
              <td>{d.online ? "now" : when(d.last_seen)}</td>
              <td className="row-actions">
                {canUpdate && client && d.state==="approved" && !isNewest(client) &&
                  <button disabled={!d.online || !client.connection?.enabled || !!sending || !!(last && Date.now()/1000-last.at<60)}
                    title={!d.online?"Connect the device first":!client.connection?.enabled?"Install Windows Connect 0.0.46 or later":last && Date.now()/1000-last.at<60?"Wait a minute before checking again":"Update from Zentryc"}
                    onClick={()=>request(client)}>{sending===d.id?"Sending…":"Update"}</button>}
                {canEdit && d.state === "pending" && <button onClick={() => run(() => api.post(`/devices/${d.id}/approve`))}>Approve</button>}
                {canEdit && <RowMenu label={"More actions for " + d.name}>
                  {canUpdate && client && isNewest(client) && <button className="ghost" disabled={!updatable(d) || !!sending} onClick={()=>request(client)}>Check for an update</button>}
                  {d.state !== "revoked" ? (
                    <button className="danger" onClick={() => confirmAction({ title: `Revoke ${d.name}?`, body: "The device loses all access at once.", action: "Revoke", danger: true })
                      .then(async (ok) => ok && run(() => api.post(`/devices/${d.id}/revoke`)))}>Revoke</button>
                  ) : (
                    <button className="ghost" onClick={() => confirmAction({ title: `Remove ${d.name}?`, body: "The revoked device and its record are deleted from the controller.", action: "Remove", danger: true })
                      .then(async (ok) => ok && run(() => api.del(`/devices/${d.id}`)))}>Remove</button>
                  )}
                </RowMenu>}
              </td>
            </tr>
          );})}
        </tbody>
      </table></div>}
      {data && shown.length === 0 && (
        (data.length ? <p className="empty">No devices match these filters.</p> : <Empty title="No devices yet" action={<a className="button" href="/devices?tab=keys">Create a setup key</a>}>Devices appear here once they enroll: install Windows Connect and sign in, or enroll a server with a setup key. New devices wait here for approval.</Empty>)
      )}
      {feed.data && <UpdateSummary data={feed.data} canEdit={canUpdate} reload={feed.reload} />}
    </Page>
  );
}
