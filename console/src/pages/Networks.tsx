import NetworkDns from "./NetworkDns";
import { Fabric, NetworkSettings } from "./NetworkSettings";
import { NetworkRoutes } from "./Routes";
import { NetworkHealthPanel } from "./Health";
import { MemberPath, PathPolicyForm, usePaths } from "./Paths";
import { useLive } from "../live";
import Rules from "./Rules";
import Posture from "./Posture";
import Audit from "./Audit";
import {useParams} from "./security";
import { navigate, useLocation } from "../nav";
import { ReactNode, useEffect, useRef, useState } from "react";
import { api, Device, PostureCheck, Rule, when } from "../api";
import { act, Badge, confirmAction, Empty, Err, InFrame, Page, Table, Tabs, useLoad } from "../ui";
import { MEMBERS_REACH } from "../words";

/** `members_can_reach`: the network's default rule ("Members can reach each other"). */
type Network = { id: string; name: string; description: string; pool: string; created_at: number; members_can_reach?: boolean };

/** Open or rules only between members, compact; the switch itself is on the Firewall tab. */
function Reach({ on }: { on: boolean | undefined }) {
  if (on === undefined) return null;
  return <Badge kind={on ? "approved" : ""}>
    <span title={on ? MEMBERS_REACH.onHelp : MEMBERS_REACH.offHelp}>{on ? MEMBERS_REACH.on : MEMBERS_REACH.off}</span>
  </Badge>;
}
type Member = { device_id: string; requested_at: number; approved: boolean };
type Permissions = { canKeys:boolean; canEdit: boolean; canRule: boolean };

export default function Networks(props: Permissions) {
  const id = useLocation().params.get("id");
  return id && /^[a-f0-9]{16}$/.test(id) ? <Detail id={id} {...props} /> : <List {...props} />;
}

function Editor({ network, cancel, saved, canPool }: {
  network?: Network; canPool?: boolean; cancel: () => void; saved: () => void;
}) {
  const [pool, setPool] = useState("");
  const [suggested, setSuggested] = useState("");
  const withPool = !network && canPool;
  useEffect(() => {
    if (!withPool) return;
    let live = true;
    api.get<{pool:string|null}>("/networks/suggest-pool").then(({pool}) => {
      if (live && pool) {setSuggested(pool);setPool(v => v || pool);}
    }).catch(() => {if (live) setError("Automatic suggestion unavailable. Enter a private subnet.");});
    return () => {live = false;};
  }, [withPool]);
  const [name, setName] = useState(network?.name ?? "");
  const [description, setDescription] = useState(network?.description ?? "");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // what a new network starts with depends on two-person approval: the controller decides, this says it first
  const settings = useLoad(() => network ? Promise.resolve(null) : api.get<{ two_person_approval: boolean }>("/settings"));
  const twoPerson = settings.data?.two_person_approval;
  return <form className="card rule-editor" aria-label={network ? "Edit network" : "New network"} onSubmit={async e => {
    e.preventDefault();
    setBusy(true);
    try {
      const input = {...(withPool ? {pool:pool.trim()} : {}), name: name.trim(), description: description.trim()};
      if (network) {
        await api.put("/networks/" + network.id, input);
        saved();
      } else {
        const created = await api.post<Network>("/networks", input);
        navigate("/networks?id=" + created.id);
      }
    } catch (e) { setError((e as Error).message); }
    finally { setBusy(false); }
  }}>
    <div className="grid2">
      <label>Network name<input required maxLength={64} value={name} placeholder="Engineering" onChange={e => setName(e.target.value)} /></label>
      <label>Description<input maxLength={512} value={description} placeholder="Who needs access and why" onChange={e => setDescription(e.target.value)} /></label>
    </div>
    {withPool && <div>
      <label>Private device network<input required placeholder="10.246.0.0/24" value={pool} onChange={e=>setPool(e.target.value)} /></label>
      <div className="row wrap">
        <small className="muted">Approved devices receive a unique IP in this network. Use a private /16 through /29 outside your LAN and VPN routes.</small>
        {suggested && <button type="button" className="ghost" onClick={()=>setPool(suggested)}>Use suggested {suggested}</button>}
      </div>
    </div>}
    {!network && !canPool && <p className="muted">An administrator who may edit firewall rules can assign a dedicated subnet in IP management.</p>}
    {!network && twoPerson !== undefined && <p className="muted start-note">{twoPerson
      ? "Members reach each other only where a rule allows it, because two-person approval is on."
      : "Members will be able to reach each other on every port. You can turn this off on the network's Firewall tab."}</p>}
    <Err msg={error} />
    <div className="row">
      <button disabled={!name.trim() || (withPool && !pool.trim()) || busy}>{network ? "Save changes" : "Create network"}</button>
      <button type="button" className="ghost" onClick={cancel}>Cancel</button>
    </div>
  </form>;
}

function List({canEdit,canRule}: Permissions) {
  const {data, error, reload} = useLoad(() => api.get<Network[]>("/networks"));
  // a network created, renamed or deleted anywhere shows without a reload
  useLive(["network_changed"], reload);
  const [create, setCreate] = useState(false);
  return <Page title="Networks" description="Group devices on the encrypted mesh. Approve join requests and choose which connections each network can make." actions={canEdit && !create && <button onClick={() => setCreate(true)}>New network</button>}>
    {create && <Editor canPool={canRule} cancel={() => setCreate(false)} saved={() => setCreate(false)} />}
    <Err msg={error} />
    {data && (data.length ? <Table>
      <thead><tr><th>Network</th><th>Network ID</th><th>Device subnet</th><th>{MEMBERS_REACH.title}</th><th>Description</th><th>Created</th></tr></thead>
      <tbody>{data.map(n => <tr key={n.id}>
        <td><a href={"/networks?id=" + n.id}>{n.name}</a></td>
        <td><code>{n.id}</code></td><td><code>{n.pool || "Shared"}</code></td><td><Reach on={n.members_can_reach} /></td><td>{n.description}</td><td>{when(n.created_at)}</td>
      </tr>)}</tbody>
    </Table> : !create && <Empty title="No networks yet" action={canEdit && <button onClick={() => setCreate(true)}>New network</button>}>A network groups devices, gives them addresses and is what firewall rules, health checks and routes are set for. Creating one changes no access until devices join it; its members can then reach each other unless two-person approval is on.</Empty>)}
  </Page>;
}

// the network page's tabs, in order; the tab is in the address
const TABS: [string, string][] = [
  ["overview", "Overview"], ["members", "Members"], ["addressing", "Addressing and DNS"], ["routing", "Routing"],
  ["firewall", "Firewall"], ["health", "Health"], ["enrollment", "Enrollment"], ["activity", "Activity"],
];
// tab names from before, so older links land on the same content
const OLD_TABS: Record<string, string> = { ip: "addressing", dns: "addressing", access: "firewall" };

function Detail({id, canEdit, canRule, canKeys}: Permissions & {id: string}) {
  const path = "/networks/" + id;
  const selector = "network:" + id;
  const {params, change} = useParams();
  const asked = params.get("tab") || "overview";
  const tab = TABS.some(([t]) => t === asked) ? asked : OLD_TABS[asked] ?? "overview";
  useEffect(() => { if (tab !== asked && OLD_TABS[asked]) change({tab}, true); }, [tab, asked]);
  const fabric = useLoad(() => api.get<Fabric>(path + "/fabric"), [id]);
  const {data, error, reload} = useLoad(() => api.get<{network: Network; dns: Record<string, string>; members: Member[]}>(path), [id]);
  // back on the overview after the Firewall tab: its default may have changed there
  const lastTab = useRef(tab);
  useEffect(() => { if (tab === "overview" && lastTab.current !== tab) reload(); lastTab.current = tab; }, [tab]);
  const devices = useLoad(() => api.get<Device[]>("/devices"));
  const rules = useLoad(() => api.get<Rule[]>("/rules"));
  const checks = useLoad(() => api.get<PostureCheck[]>("/posture-checks"));
  const paths = usePaths();
  // members coming online, asking to join or changing health show without a refresh
  useLive(["device_online", "device_offline", "approval_pending", "health_changed", "network_changed"], () => { reload(); devices.reload(); });
  const [editing, edit] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [choice, choose] = useState("");
  const run = act(setErr, () => {choose(""); reload(); devices.reload(); fabric.reload();});
  const approve = (device: string) => run(() => api.put(path + "/members/" + device, {}));
  const available = devices.data?.filter(d => d.state === "approved" && !data?.members.some(m => m.device_id === d.id));
  const approved = data?.members.filter(m => m.approved) ?? [];
  const waiting = data?.members.filter(m => !m.approved) ?? [];
  const online = new Set(devices.data?.filter(d => d.online).map(d => d.id));
  const memberDevices = approved.map(m => devices.data?.find(d => d.id === m.device_id)).filter((d): d is Device => !!d);
  const quarantined = memberDevices.filter(d => d.quarantine);
  const failing = memberDevices.filter(d => !d.quarantine && d.posture?.some(p => !p.ok));
  const related = rules.data?.filter(r => r.network === id || r.src.includes(selector) || r.dst.includes(selector));
  const ownChecks = checks.data?.filter(c => c.network_id === id || (!c.network_id && !c.device_id));
  // a tab's content is part of this page: create and edit stay here and come back to the tab
  const embedded = (label: string, body: ReactNode) => <InFrame frame={{embedded: true, tab: label}}>{body}</InFrame>;
  const label = TABS.find(([t]) => t === tab)![1];
  return <Page title={data?.network.name ?? "Network"} description={data && <>Network <code>{id}</code>{data.network.description ? " · " + data.network.description : ""}</>} actions={<>
    <a href="/networks">All networks</a>
    <button className="ghost" onClick={() => {reload(); devices.reload(); rules.reload(); fabric.reload(); checks.reload();}}>Refresh</button>
    {canEdit && data && <button onClick={() => edit(true)}>Edit network</button>}
  </>}>
    <Err msg={error ?? devices.error ?? rules.error ?? fabric.error ?? err} />
    {data && <>
      {editing && <Editor network={data.network} cancel={() => edit(false)} saved={() => {edit(false); reload();}} />}
      <Tabs label="Network sections" tabs={TABS.map(([t, text]) => [t, t === "members" && waiting.length ? <>{text} <small className="count">{waiting.length}</small></> : text])}
        current={tab} select={t => navigate("/networks?id=" + id + (t === "overview" ? "" : "&tab=" + t))} />
      <div className="sec" aria-label={label}>
      {tab === "overview" && <>
        <div className="stat-row">
          <button className="ghost stat" onClick={() => change({tab: "members"})}><strong>{approved.length}</strong>Members</button>
          <button className="ghost stat" onClick={() => change({tab: "members"})}><strong>{approved.filter(m => online.has(m.device_id)).length}</strong>Online</button>
          <button className="ghost stat" onClick={() => change({tab: "members"})}><strong>{waiting.length}</strong>Waiting to join</button>
          <button className="ghost stat" onClick={() => change({tab: "firewall"})}><strong>{related?.filter(r => r.enabled).length ?? 0}</strong>Active rules</button>
          <button className="ghost stat" onClick={() => change({tab: "health"})}><strong>{ownChecks?.length ?? 0}</strong>Health checks</button>
          <button className="ghost stat" onClick={() => change({tab: "addressing"})}><strong>{fabric.data?.pool || "Shared"}</strong>Address pool</button>
        </div>
        <p className="facts-line members-reach">{MEMBERS_REACH.title}: <Reach on={data.network.members_can_reach} />
          <span>{data.network.members_can_reach ? MEMBERS_REACH.onHelp : MEMBERS_REACH.offHelp}</span>
          <a href={"/networks?id=" + id + "&tab=firewall"}>Change on the Firewall tab</a></p>
        <section className="sec-box">
          <h2>Needs attention</h2>
          {waiting.length || quarantined.length || failing.length ? <ul className="attention">
            {!!waiting.length && <li><Badge kind="pending">{waiting.length} waiting</Badge> {waiting.length === 1 ? "A device asks" : "Devices ask"} to join. <button className="link" onClick={() => change({tab: "members"})}>Review members</button></li>}
            {!!quarantined.length && <li><Badge kind="revoked">{quarantined.length} quarantined</Badge> {quarantined.map(d => <a key={d.id} href={"/devices?device=" + d.id + "&tab=health"}>{d.name} </a>)}</li>}
            {!!failing.length && <li><Badge kind="pending">{failing.length} failing a check</Badge> {failing.map(d => <a key={d.id} href={"/devices?device=" + d.id + "&tab=health"}>{d.name} </a>)}</li>}
          </ul> : <p className="muted">Nothing needs attention.</p>}
        </section>
        <section className="sec-box">
          <h2>Shortcuts</h2>
          <div className="row wrap">
            <button className="ghost" onClick={async () => {
              try { await navigator.clipboard.writeText(id); setCopied(true); }
              catch { setErr("Select the network ID and copy it manually."); }
            }}>{copied ? "Copied" : "Copy network ID"}</button>
            {canEdit && <button className="ghost" onClick={() => change({tab: "members"})}>Add a device</button>}
            {canEdit && canKeys && <button className="ghost" onClick={() => change({tab: "enrollment"})}>Invite a device</button>}
            {canRule && <button className="ghost" onClick={() => change({tab: "firewall", network: id})}>Create a rule</button>}
            <a className="button" href={"/policy?tab=reach&src=network:" + id + "&dst=network:" + id}>View reach</a>
          </div>
          <p className="muted">{fabric.data?.discoverable ? "New devices can request access with this ID using your organization’s client." : "Enroll devices first or enable discovery in Enrollment."} Existing firewall rules still apply.</p>
        </section>
        {canEdit && <div><button className="danger" onClick={() => confirmAction({ title: "Delete " + data.network.name + "?", body: "The network and all its memberships are deleted.", action: "Delete network", danger: true })
          .then(async (ok) => ok && act(setErr, () => navigate("/networks"))(() => api.del(path)))}>Delete network</button></div>}
      </>}
      {tab === "members" && <PathPolicyForm id={id} canEdit={canEdit && canRule} saved={paths.reload} />}
      {tab === "members" && <section className="sec-box">
        <h2>Members · {approved.length} approved</h2>
        {canEdit && !!available?.length && <div className="row wrap">
          <select aria-label="Device to add" value={choice} onChange={e => choose(e.target.value)}>
            <option value="">Select an enrolled device</option>
            {available.map(d => <option key={d.id} value={d.id}>{d.name} · {d.ip}</option>)}
          </select>
          <button disabled={!choice} onClick={() => approve(choice)}>Add device</button>
        </div>}
        {data.members.length ? <Table><thead><tr><th>Device</th><th>Pool address</th><th>Network IP</th><th>Membership</th><th>Health checks</th><th>Paths</th><th>Requested</th><th /></tr></thead>
          <tbody>{data.members.map(m => {
            const d = devices.data?.find(d => d.id === m.device_id);
            return <tr key={m.device_id}>
              <td><a href={"/devices?device=" + m.device_id}>{d?.name ?? m.device_id}</a> {d && (d.online ? " · Online" : " · Offline")}</td>
              <td>{fabric.data?.addresses[m.device_id] || "—"}</td>
              <td>{d?.ip}</td><td><Badge kind={m.approved ? "approved" : "pending"}>{m.approved ? "Approved" : "Pending"}</Badge></td>
              <td>{d?.quarantine ? <Badge kind="revoked">Quarantined</Badge> :
                d?.posture?.length ? <span title={d.posture.map(p => p.name + " · " + p.detail).join("\n")}>
                  {d.posture.filter(p => p.ok).length} of {d.posture.length} passed
                </span> : "Awaiting report"}</td>
              <td>{m.approved && <MemberPath paths={paths.data} network={id} device={m.device_id} />}</td>
              <td>{when(m.requested_at)}</td>
              <td className="row-actions">{canEdit && <>
                {d?.state === "pending" ? <a href={"/devices?device=" + d.id}>Review device</a> : !m.approved && <button onClick={() => approve(m.device_id)}>Approve</button>}
                <button className="ghost" onClick={() => confirmAction({ title: (m.approved ? "Remove " : "Reject ") + (d?.name ?? m.device_id) + "?",
                  body: m.approved ? "The device leaves this network." : "The request to join this network is rejected.", action: m.approved ? "Remove" : "Reject", danger: true })
                  .then(async (ok) => ok && run(() => api.del(path + "/members/" + m.device_id)))}>{m.approved ? "Remove" : "Reject"}</button>
              </>}</td>
            </tr>;
          })}</tbody>
        </Table> : <Empty title="No members yet" action={canEdit && canKeys && <button className="ghost" onClick={() => change({tab: "enrollment"})}>Invite a device</button>}>
          Members are the devices in this network. Add an enrolled device above, or let new devices ask to join with the network ID.
        </Empty>}
      </section>}
      {tab === "addressing" && <>
        {fabric.data && <NetworkSettings key={"ip" + JSON.stringify(fabric.data)} tab="ip" id={id} config={fabric.data} devices={devices.data || []} canConfigure={canRule && canEdit} canInvite={canEdit && canKeys} reload={fabric.reload} />}
        <NetworkDns key={id + JSON.stringify(data.dns)} path={path} rules={data.dns ?? {}} canEdit={canEdit && canRule} reload={reload} />
      </>}
      {tab === "routing" && embedded(label, <NetworkRoutes id={id} />)}
      {tab === "firewall" && embedded(label, <Rules canEdit={canRule} network={id} />)}
      {tab === "health" && embedded(label, <>
        <NetworkHealthPanel id={id} canEdit={canRule} />
        <Posture canEdit={canRule} fixedNetwork={id} />
      </>)}
      {tab === "enrollment" && fabric.data && <NetworkSettings key={"enrollment" + JSON.stringify(fabric.data)} tab="enrollment" id={id} config={fabric.data} devices={devices.data || []} canConfigure={canRule && canEdit} canInvite={canEdit && canKeys} reload={fabric.reload} />}
      {tab === "activity" && embedded(label, <Audit scope={id} />)}
      </div>
    </>}
  </Page>;
}
