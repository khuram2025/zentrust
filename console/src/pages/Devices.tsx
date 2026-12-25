import { compareVersions, newestKnown, requestUpdate, status, type Client, type UpdateFeed } from "./Updates";
import { ReactNode, useState } from "react";
import { api, Device, when } from "../api";
import { usePending } from "../pending";
import { DataTable } from "../table";
import { act, Badge, confirmAction, Err, FilterGroup, Page, Panel, RowMenu, Search, useLoad, Empty } from "../ui";

import { AccessBadge, accessEndsSoon, accessText } from "./DeviceAccess";
import DeviceDetail from "./DeviceDetail";
import { ControlFact, ControlText, useConnectivity, type Reading } from "./Connectivity";
import { controlLine } from "./controlPath";
import { useParams } from "./security";
import { useLive } from "../live";
import { ago } from "../words";

const STATUS: [string, string, (d: Device) => boolean][] = [
  ["online", "Online", (d) => d.online],
  ["offline", "Offline", (d) => !d.online],
];
const STATE: [string, string, (d: Device) => boolean][] = [
  ["approved", "Approved", (d) => d.state === "approved"],
  ["pending", "Awaiting approval", (d) => d.state === "pending"],
  ["revoked", "Revoked", (d) => d.state === "revoked"],
];
const failing = (d: Device) => results(d).some((r) => !r.ok);
const results = (d: Device) => [...(d.posture ?? []), ...d.server_posture];
/** Approved, in no quarantine, with health checks that all pass. */
export const compliant = (d: Device) => d.state === "approved" && !d.quarantine && results(d).length > 0 && !failing(d);
// cut off, limited by a check it fails, without access or waiting for approval; a check that only reports needs no one
export const attention = (d: Device) => d.state !== "revoked" && (!!d.quarantine || !!d.limited_by.length || d.access_ended || d.state === "pending");
const HEALTH: [string, string, (d: Device) => boolean][] = [
  ["attention", "Needs attention", attention],
  ["compliant", "Passes every check", compliant],
  ["quarantined", "In quarantine", (d) => !!d.quarantine],
  ["limited", "Limited by a check", (d) => !!d.limited_by.length],
  ["failing", "Failing a check", failing],
  ["access", "Access ended or ending", (d) => d.access_ended || accessEndsSoon(d)],
  ["routes", "Routes waiting", (d) => d.advertised_routes.some((r) => !d.approved_routes.includes(r))],
];

/** What a device's checks come to, worst first: `[order, badge, text, why]`. */
export function healthOf(d: Device): [order: number, badge: string, text: string, why: string] {
  const all = results(d), bad = all.filter((r) => !r.ok);
  const why = bad.map((r) => r.name + (r.detail ? ": " + r.detail : "")).join("\n");
  if (d.quarantine) return [0, "revoked", "Quarantined", d.quarantine];
  if (d.limited_by.length) return [1, "revoked", "Limited access", "Fails " + d.limited_by.join(", ")];
  if (bad.length) return [2, "pending", bad.length + " of " + all.length + " failing", why];
  return all.length ? [4, "approved", "Passes " + all.length, ""] : [3, "", "No checks", ""];
}
export function DeviceHealth({ d }: { d: Device }) {
  const [, kind, text, why] = healthOf(d);
  return kind ? <span title={why || undefined}><Badge kind={kind}>{text}</Badge></span> : <span className="muted">{text}</span>;
}

/** One device beside the list: what it is, how it does, and the ways into its own page. */
function Peek({ d, reach, close, actions }: { d: Device; reach: Reading; close: () => void; actions: ReactNode }) {
  const checks = results(d);
  const page = (tab: string) => "/devices?device=" + d.id + (tab && "&tab=" + tab);
  return <Panel title={d.name} sub={<Badge kind={d.state}>{d.state}</Badge>} onClose={close}>
    <div className="line"><a className="button" href={page("")}>Open device</a><div className="actions row-actions">{actions}</div></div>
    <dl className="facts">
      <dt>Status</dt><dd><span className={d.online ? "dot on" : "dot"} />{d.online ? "Online" : "Offline, last seen " + ago(d.last_seen)}</dd>
      {reach.view !== null && <><dt>Controller connection</dt><dd className="words"><ControlFact d={d} from={reach} /></dd></>}
      <dt>Health</dt><dd><DeviceHealth d={d} />{d.quarantine && <div className="small">{d.quarantine}</div>}</dd>
      <dt>System</dt><dd>{d.os}</dd>
      <dt>Client</dt><dd>{d.client_version || "—"}</dd>
      <dt>Owner</dt><dd>{d.user ?? "—"}</dd>
      <dt>Tags</dt><dd>{d.tags.join(", ") || "—"}</dd>
      <dt>Address</dt><dd><code>{d.ip}</code></dd>
      {d.dns_name && <><dt>DNS name</dt><dd><code>{d.dns_name}</code></dd></>}
      {!!d.advertised_routes.length && <><dt>Routes</dt><dd>{d.advertised_routes.map((r) => <div key={r}>{r}{!d.approved_routes.includes(r) && <span className="muted small"> waiting</span>}</div>)}</dd></>}
      <dt>Access</dt><dd>{accessText(d)}</dd>
      <dt>Enrolled</dt><dd>{when(d.created_at)}</dd>
    </dl>
    {!!checks.length && <><h3>Health checks</h3>
      <table><tbody>{checks.map((r) => <tr key={r.name}><td>{r.name}{!r.ok && <div className="muted small">{r.detail}</div>}</td>
        <td><Badge kind={r.ok ? "approved" : "revoked"}>{r.ok ? "Passed" : "Failed"}</Badge></td></tr>)}</tbody></table></>}
    <p className="row wrap"><a href={page("health")}>Health</a><a href={page("access")}>Network access</a><a href={page("settings")}>Settings</a><a href={"/monitor?q=" + d.id}>Activity</a></p>
  </Panel>;
}

type Installer = { version: string; size: number; sha256: string; lab_only: boolean };

/** The controller's own copy of the Windows client, or the public download where there is none to offer. */
export function WindowsDownload() {
  const { data } = useLoad(() => api.get<Installer | null>("/downloads/windows-x64"));
  if (!data) return <a className="button" href="https://zentryc.com/zentrust/downloads/windows/">Download Windows Connect</a>;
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
  const { params, change } = useParams();
  const open = params.get("device");
  // the ticked filters are in the address, such as ?health=quarantined; ?attention=1 is an earlier link
  const ticked = (g: string) => (params.get(g.toLowerCase()) ?? (g === "Health" && params.get("attention") === "1" ? "attention" : "")).split(",").filter(Boolean);
  const picked: Record<string, string[]> = { Status: ticked("Status"), State: ticked("State"), Health: ticked("Health") };
  const feed = useLoad(() => api.get<UpdateFeed>("/updates"));
  const reach = useConnectivity();
  // undefined until known, and from a controller that does not say
  const controlOf = (d: Device) => (reach.view ? controlLine(reach.view, d) : undefined);
  const [sending,send] = useState("");
  const [chosen,choose] = useState<string[]>([]);
  const [requests,setRequests] = useState<Record<string,{version:string;at:number}>>({});
  const clients = new Map(feed.data?.clients.map(c=>[c.id,c]));
  const waiting = usePending();
  const run = act(setErr, () => {reload();feed.reload();waiting.reload();});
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
      canRule={canRule} onChange={reload} error={error} reach={reach} />;
  }

  const actions = (d: Device) => {
    const client = clients.get(d.id), last = client?.connection?.last;
    return <>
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
    </>;
  };
  const peek = data?.find((d) => d.id === params.get("peek"));

  return (
    <Page
      title="Devices"
      actions={<>
        <a className="button" href="/devices?tab=keys">Setup keys</a>
        <WindowsDownload />
      </>}
      filters={
        <>
          <Search label="Search devices" value={filter} onChange={setFilter} />
          {groups.map(([g, opts]) => (
            <FilterGroup
              key={g}
              title={g}
              options={opts.map(([id, label, is]) => ({ id, label, count: (data ?? []).filter(is).length }))}
              picked={picked[g] ?? []}
              onChange={(p) => change({ [g.toLowerCase()]: p.join(","), ...(g === "Health" ? { attention: "" } : {}) }, true)}
            />
          ))}
        </>
      }
      panel={peek && <Peek key={peek.id} d={peek} reach={reach} close={() => change({ peek: "" }, true)} actions={actions(peek)} />}
    >
      <Err msg={error ?? err ?? feed.error} />
      {data && <DataTable id="devices" label="Devices" rows={shown} rowKey={(d) => d.id} open={peek?.id} onOpen={(d) => change({ peek: d.id }, true)}
        toolbar={canUpdate && <>
          <button disabled={!chosen.some(id => shown.some(d => d.id === id && updatable(d))) || !!sending} onClick={requestSelected}>
            {sending==="selected" ? "Sending…" : "Update selected" + (chosen.length ? " (" + chosen.length + ")" : "")}</button>
          <span className="muted small">Tick online Windows clients to update them together.</span>
        </>}
        columns={[
          ...(canUpdate ? [{ id: "select", label: "Update", fixed: true, cell: (d: Device) => updatable(d) && <input type="checkbox" aria-label={"Select " + d.name + " for update"} checked={chosen.includes(d.id)}
            onChange={e => choose(e.target.checked ? [...chosen, d.id] : chosen.filter(x => x !== d.id))} /> }] : []),
          { id: "name", label: "Name", fixed: true, sort: (d) => d.name, cell: (d) => <>
            <a className="nowrap" href={"/devices?device=" + d.id}>{d.name}</a>
            {d.state !== "approved" && <> <Badge kind={d.state}>{d.state === "pending" ? "waiting for approval" : d.state}</Badge></>}
            {" "}<AccessBadge d={d} />
            {d.temporary && <> <span title="Removed once it has been offline for an hour"><Badge kind="tag">temporary</Badge></span></>}
            {d.advertised_routes.some((r) => !d.approved_routes.includes(r)) && <> <Badge kind="pending">routes waiting</Badge></>}
            {(names.get(d.name.toLowerCase()) ?? 0) > 1 && d.state !== "revoked" && <> <span title="Another device has the same name. Rename one on its Settings tab."><Badge kind="pending">duplicate name</Badge></span>
              {d.dns_name && <div className="small"><code>{d.dns_name}</code></div>}</>}
          </> },
          { id: "status", label: "Status", sort: (d) => (d.online ? Infinity : d.last_seen), cell: (d) => <span className="nowrap" title={d.online ? undefined : "Last seen " + when(d.last_seen)}>
            <span className={d.online?"dot on":"dot"} />{d.online ? "Online" : <>Offline{d.last_seen && <span className="muted small"> · {ago(d.last_seen)}</span>}</>}</span> },
          { id: "health", label: "Health", sort: (d) => healthOf(d)[0], cell: (d) => <DeviceHealth d={d} /> },
          { id: "controller", label: "Controller connection", off: true, sort: (d) => controlOf(d)?.text, cell: (d) => { const line = controlOf(d); return line ? <ControlText line={line} /> : <span className="muted">—</span>; } },
          { id: "state", label: "State", off: true, sort: (d) => d.state, cell: (d) => <Badge kind={d.state}>{d.state}</Badge> },
          { id: "owner", label: "Owner or tags", sort: (d) => d.user ?? d.tags.join(), cell: (d) => d.user ?? d.tags.map((t) => <Badge key={t} kind="tag">tag:{t}</Badge>) },
          { id: "ip", label: "Address", sort: (d) => d.ip, cell: (d) => <code>{d.ip}</code> },
          { id: "version", label: "Version", sort: (d) => d.client_version, cell: (d) => {
            const client = clients.get(d.id), last = client?.connection?.last, label = updateStatus(d, client);
            return <><code>{d.client_version || "—"}</code>
              {label && <div role="status" className="small muted update-note">{label}{last && " · requested " + when(last.at)}</div>}</>;
          } },
          { id: "os", label: "System", off: true, sort: (d) => d.os, cell: (d) => d.os },
          { id: "dns", label: "DNS name", off: true, sort: (d) => d.dns_name, cell: (d) => d.dns_name && <code>{d.dns_name}</code> },
          { id: "seen", label: "Last seen", off: true, sort: (d) => (d.online ? Infinity : d.last_seen), cell: (d) => (d.online ? "now" : when(d.last_seen)) },
          { id: "access", label: "Access", off: true, sort: (d) => d.access_until ?? Infinity, cell: (d) => accessText(d) },
          { id: "created", label: "Enrolled", off: true, sort: (d) => d.created_at, cell: (d) => when(d.created_at) },
        ]}
        actions={actions}
        empty={data.length ? <p className="empty">No devices match these filters.</p>
          : <Empty title="No devices yet" action={<a className="button" href="/devices?tab=keys">Create a setup key</a>}>Devices appear here once they enroll: install Windows Connect and sign in, or enroll a server with a setup key. New devices wait under Approvals.</Empty>} />}
    </Page>
  );
}
