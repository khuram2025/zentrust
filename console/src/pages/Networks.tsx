import NetworkDns from "./NetworkDns";
import { Fabric, NetworkSettings } from "./NetworkSettings";
import { RoutesPage } from "./Routes";
import { NetworkHealthPanel } from "./Health";
import { MemberPath, PathPolicyForm, usePaths } from "./Paths";
import { useLive } from "../live";
import Rules from "./Rules";
import Posture from "./Posture";
import SetupKeys from "./SetupKeys";
import { DeviceHealth, healthOf, WindowsDownload } from "./Devices";
import {useParams} from "./security";
import { navigate, useLocation } from "../nav";
import { ReactNode, useEffect, useRef, useState } from "react";
import { api, can, Device, Me, PostureCheck, Rule, when } from "../api";
import { usePending } from "../pending";
import { DataTable } from "../table";
import { act, Badge, confirmAction, Empty, Err, InFrame, Page, Tabs, useLoad } from "../ui";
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
/** In the list, a network also says how its members do. */
type Listed = Network & { members: number; online: number; waiting: number; attention: number };
type Member = { device_id: string; requested_at: number; approved: boolean };
type Permissions = { canKeys:boolean; canEdit: boolean; canRule: boolean; owner: boolean };

export default function Networks({ me }: { me: Me }) {
  const id = useLocation().params.get("id");
  const props = { canKeys: can(me, "keys"), canEdit: can(me, "groups"), canRule: can(me, "rules"), owner: can(me, "admins") };
  return id && /^[a-f0-9]{16}$/.test(id) ? <Detail id={id} {...props} /> : <List {...props} />;
}

function Editor({ network, cancel, saved, canPool }: {
  network?: Network; canPool?: boolean; cancel?: () => void; saved: () => void;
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
    {network && <h2>Name and description</h2>}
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
    {!network && !canPool && <p className="muted">An administrator who may edit firewall rules can assign a dedicated subnet on its Settings tab.</p>}
    {!network && twoPerson !== undefined && <p className="muted start-note">{twoPerson
      ? "Members reach each other only where a rule allows it, because two-person approval is on."
      : "Members will be able to reach each other on every port. You can turn this off on the network's Firewall tab."}</p>}
    <Err msg={error} />
    <div className="row">
      <button disabled={!name.trim() || (withPool && !pool.trim()) || busy || (network && name === network.name && description === network.description)}>{network ? "Save changes" : "Create network"}</button>
      {cancel && <button type="button" className="ghost" onClick={cancel}>Cancel</button>}
    </div>
  </form>;
}

function List({canEdit,canRule}: Permissions) {
  const {data, error, reload} = useLoad(() => api.get<Listed[]>("/networks"));
  // a network created, renamed or deleted anywhere, and members coming and going, show without a reload
  useLive(["network_changed", "device_online", "device_offline", "approval_pending", "health_changed"], reload);
  const [create, setCreate] = useState(false);
  const to = (n: Listed, tab: string) => "/networks?id=" + n.id + "&tab=" + tab;
  return <Page title="Networks" description="Groups of devices with their own addresses, rules, health checks, routes and DNS." actions={canEdit && !create && <button onClick={() => setCreate(true)}>New network</button>}>
    {create && <Editor canPool={canRule} cancel={() => setCreate(false)} saved={() => setCreate(false)} />}
    <Err msg={error} />
    {data && <DataTable id="networks" label="Networks" rows={data} rowKey={n => n.id} onOpen={n => navigate("/networks?id=" + n.id)}
      search={data.length > 5 ? {label: "Search networks", text: n => [n.name, n.description, n.id, n.pool].join(" ")} : undefined}
      columns={[
        {id: "name", label: "Network", fixed: true, sort: n => n.name, cell: n => <><a href={"/networks?id=" + n.id}>{n.name}</a>{n.description && <div className="muted small">{n.description}</div>}</>},
        {id: "members", label: "Members", num: true, sort: n => n.members, cell: n => n.members},
        {id: "online", label: "Online", num: true, sort: n => n.online, cell: n => n.online},
        {id: "waiting", label: "Waiting to join", num: true, sort: n => n.waiting, cell: n => n.waiting ? <a href={to(n, "members")}><Badge kind="pending">{n.waiting}</Badge></a> : 0},
        {id: "health", label: "Health", sort: n => n.members ? n.attention : null, cell: n => !n.members ? <span className="muted">No members</span>
          : n.attention ? <a href={to(n, "health")}><Badge kind="revoked">{n.attention} cut off or limited</Badge></a> : <Badge kind="approved">All fine</Badge>},
        {id: "reach", label: MEMBERS_REACH.title, sort: n => n.members_can_reach, cell: n => <Reach on={n.members_can_reach} />},
        {id: "pool", label: "Device subnet", sort: n => n.pool, cell: n => <code>{n.pool || "Shared"}</code>},
        {id: "id", label: "Network ID", cell: n => <code>{n.id}</code>},
        {id: "created", label: "Created", off: true, sort: n => n.created_at, cell: n => when(n.created_at)},
      ]}
      empty={create ? <></> : <Empty title="No networks yet" action={canEdit && <button onClick={() => setCreate(true)}>New network</button>}>A network groups devices, gives them addresses and is what firewall rules, health checks and routes are set for. Creating one changes no access until devices join it; its members can then reach each other unless two-person approval is on.</Empty>} />}
  </Page>;
}

// the network page's tabs, in order; the tab is in the address
const TABS: [string, string][] = [
  ["overview", "Overview"], ["members", "Members"], ["access", "Access"], ["firewall", "Firewall"],
  ["health", "Health"], ["routing", "Routing"], ["dns", "DNS"], ["settings", "Settings"],
];
// tab names from before, so older links land on the same content
const OLD_TABS: Record<string, string> = { ip: "settings", addressing: "settings", enrollment: "access" };

/** What a new network still needs, in order, until its first device is in and may reach something. */
function Setup({ id, fabric, members, approved, reachable, canEdit, canRule, canKeys, go }: {
  id: string; fabric: Fabric; members: number; approved: number; reachable: boolean; go: (tab: string) => void;
} & Omit<Permissions, "owner">) {
  const [copied, setCopied] = useState(false);
  const steps: [string, boolean, ReactNode][] = [
    ["Give it addresses", true, <p>{fabric.pool ? <>Members get an address in <code>{fabric.pool}</code>.</> : "Members use the shared network addresses."} <button className="link" onClick={() => go("settings")}>Change</button></p>],
    ["Let a device in", members > 0, <>
      {fabric.discoverable ? <p>On the device, install Windows Connect, choose Join a network and enter <code>{id}</code>{" "}
        <button className="link" onClick={() => navigator.clipboard?.writeText(id).then(() => setCopied(true), () => {})}>{copied ? "Copied" : "Copy"}</button></p>
        : <p>New devices cannot find this network by its ID yet. {canRule && canEdit ? <button className="link" onClick={() => go("access")}>Turn discovery on</button> : "An owner can turn discovery on under Access."}</p>}
      <WindowsDownload />
      <p>{canKeys && canEdit && <><button className="link" onClick={() => go("access")}>Create a setup key</button> for a server. </>}{canEdit && <><button className="link" onClick={() => go("members")}>Add an enrolled device</button>.</>}</p></>],
    ["Approve the device", approved > 0, <p>{members > approved ? <>A device is waiting. <a href="/devices?tab=approvals">Review it under Approvals</a></> : <>It shows under <a href="/devices?tab=approvals">Approvals</a> once it asks to join.</>}</p>],
    ["Decide what members may reach", reachable, <p>{reachable ? "Members can reach something already." : "Nothing is allowed yet."} <button className="link" onClick={() => go("firewall")}>Firewall</button></p>],
  ];
  const done = steps.filter(([, d]) => d).length;
  if (approved > 0 && reachable) return null;
  return <section className="card" aria-label="Set up this network">
    <header><h2>Set up this network</h2><span className="badge">{done} of {steps.length} done</span></header>
    <ol className="start-steps">{steps.map(([title, ok, body], i) =>
      <li key={title} data-done={ok}><strong>{ok ? "✓ " : i + 1 + " · "}{title}</strong>{body}</li>)}</ol>
  </section>;
}

function Detail({id, canEdit, canRule, canKeys, owner}: Permissions & {id: string}) {
  const path = "/networks/" + id;
  const selector = "network:" + id;
  const {params, change} = useParams();
  const asked = params.get("tab") || "overview";
  const tab = TABS.some(([t]) => t === asked) ? asked : OLD_TABS[asked] ?? "overview";
  useEffect(() => {
    if (asked === "activity") navigate("/monitor?tab=activity&q=" + id, true);
    else if (tab !== asked && OLD_TABS[asked]) change({tab}, true);
  }, [tab, asked]);
  const fabric = useLoad(() => api.get<Fabric>(path + "/fabric"), [id]);
  const {data, error, reload} = useLoad(() => api.get<{network: Network; dns: Record<string, string>; members: Member[]}>(path), [id]);
  // back on the overview after the Firewall tab: its default may have changed there
  const lastTab = useRef(tab);
  useEffect(() => { if (tab === "overview" && lastTab.current !== tab) reload(); lastTab.current = tab; }, [tab]);
  const devices = useLoad(() => api.get<Device[]>("/devices"));
  const rules = useLoad(() => api.get<Rule[]>("/rules"));
  const checks = useLoad(() => api.get<PostureCheck[]>("/posture-checks"));
  const paths = usePaths();
  const pending = usePending();
  // members coming online, asking to join or changing health show without a refresh
  useLive(["device_online", "device_offline", "approval_pending", "health_changed", "network_changed", "policy_changed"], () => { reload(); devices.reload(); rules.reload(); checks.reload(); });
  const [err, setErr] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [choice, choose] = useState("");
  const [saved, setSaved] = useState(0);
  const run = act(setErr, () => {choose(""); reload(); devices.reload(); fabric.reload(); pending.reload();});
  const approve = (device: string) => run(() => api.put(path + "/members/" + device, {}));
  const device = (id: string) => devices.data?.find(d => d.id === id);
  const available = devices.data?.filter(d => d.state === "approved" && !data?.members.some(m => m.device_id === d.id));
  const approved = data?.members.filter(m => m.approved) ?? [];
  const waiting = data?.members.filter(m => !m.approved) ?? [];
  const memberDevices = approved.map(m => device(m.device_id)).filter((d): d is Device => !!d);
  const quarantined = memberDevices.filter(d => d.quarantine);
  const failing = memberDevices.filter(d => !d.quarantine && d.limited_by.length);
  const related = rules.data?.filter(r => r.network === id || r.src.includes(selector) || r.dst.includes(selector));
  const ownChecks = checks.data?.filter(c => c.network_id === id || (!c.network_id && !c.device_id));
  // a tab's content is part of this page: create and edit stay here and come back to the tab
  const embedded = (label: string, body: ReactNode) => <InFrame frame={{embedded: true, tab: label}}>{body}</InFrame>;
  const label = TABS.find(([t]) => t === tab)![1];
  const go = (tab: string) => change({tab});
  const settings = (part: string) => fabric.data && <NetworkSettings key={part + JSON.stringify(fabric.data)} tab={part} id={id} config={fabric.data} devices={devices.data || []} canConfigure={canRule && canEdit} canInvite={canEdit && canKeys} reload={fabric.reload} />;
  return <Page title={data?.network.name ?? "Network"} description={data && <>Network <code>{id}</code>{data.network.description ? " · " + data.network.description : ""}</>}
    actions={<><a href={"/monitor?tab=activity&q=" + id}>Activity</a><a href="/networks">All networks</a></>}>
    <Err msg={error ?? devices.error ?? rules.error ?? fabric.error ?? err} />
    {data && <>
      <Tabs label="Network sections" tabs={TABS.map(([t, text]) => [t, t === "members" && waiting.length ? <>{text} <small className="count">{waiting.length}</small></> : text])}
        current={tab} select={t => navigate("/networks?id=" + id + (t === "overview" ? "" : "&tab=" + t))} />
      <div className="stack" aria-label={label}>
      {tab === "overview" && <>
        {fabric.data && rules.data && <Setup id={id} fabric={fabric.data} members={data.members.length} approved={approved.length} canEdit={canEdit} canRule={canRule} canKeys={canKeys} go={go}
          reachable={!!data.network.members_can_reach || !!related?.some(r => r.enabled && r.action === "allow")} />}
        <div className="figures">
          <button className="ghost" onClick={() => go("members")}><strong>{approved.length}</strong>Members</button>
          <button className="ghost" onClick={() => go("members")}><strong>{memberDevices.filter(d => d.online).length}</strong>Online</button>
          <button className="ghost" onClick={() => go("members")}><strong>{waiting.length}</strong>Waiting to join</button>
          <button className="ghost" onClick={() => go("firewall")}><strong>{related?.filter(r => r.enabled).length ?? 0}</strong>Active rules</button>
          <button className="ghost" onClick={() => go("health")}><strong>{ownChecks?.length ?? 0}</strong>Health checks</button>
          <button className="ghost" onClick={() => go("settings")}><strong>{fabric.data?.pool || "Shared"}</strong>Address pool</button>
        </div>
        <p className="facts-line members-reach">{MEMBERS_REACH.title}: <Reach on={data.network.members_can_reach} />
          <span>{data.network.members_can_reach ? MEMBERS_REACH.onHelp : MEMBERS_REACH.offHelp}</span>
          <a href={"/networks?id=" + id + "&tab=firewall"}>Change on the Firewall tab</a></p>
        <section className="card">
          <h2>Needs attention</h2>
          {waiting.length || quarantined.length || failing.length ? <ul className="attention">
            {!!waiting.length && <li><Badge kind="pending">{waiting.length} waiting</Badge> {waiting.length === 1 ? "A device asks" : "Devices ask"} to join. <button className="link" onClick={() => go("members")}>Review members</button></li>}
            {!!quarantined.length && <li><Badge kind="revoked">{quarantined.length} quarantined</Badge> {quarantined.map(d => <a key={d.id} href={"/devices?device=" + d.id + "&tab=health"}>{d.name} </a>)}</li>}
            {!!failing.length && <li><Badge kind="revoked">{failing.length} limited by a check</Badge> {failing.map(d => <a key={d.id} href={"/devices?device=" + d.id + "&tab=health"}>{d.name} </a>)}</li>}
          </ul> : <p className="muted">Nothing needs attention.</p>}
        </section>
        <div className="row wrap">
          <button className="ghost" onClick={async () => {
            try { await navigator.clipboard.writeText(id); setCopied(true); }
            catch { setErr("Select the network ID and copy it manually."); }
          }}>{copied ? "Copied" : "Copy network ID"}</button>
          {canEdit && <button className="ghost" onClick={() => go("members")}>Add a device</button>}
          {canEdit && canKeys && <button className="ghost" onClick={() => go("access")}>Invite a device</button>}
          {canRule && <button className="ghost" onClick={() => change({tab: "firewall", network: id})}>Create a rule</button>}
          <a className="button" href={"/policy?tab=test&src=network:" + id + "&dst=network:" + id}>Test access</a>
        </div>
      </>}
      {tab === "members" && <DataTable id="members" label="Members" rows={data.members} rowKey={m => m.device_id}
        search={data.members.length > 5 ? {label: "Search members", text: m => { const d = device(m.device_id); return [d?.name, d?.user, d?.ip, fabric.data?.addresses[m.device_id], ...(d?.tags ?? [])].join(" "); }} : undefined}
        toolbar={canEdit && !!available?.length && <>
          <select aria-label="Device to add" value={choice} onChange={e => choose(e.target.value)}>
            <option value="">Select an enrolled device</option>
            {available.map(d => <option key={d.id} value={d.id}>{d.name} · {d.ip}</option>)}
          </select>
          <button disabled={!choice} onClick={() => approve(choice)}>Add device</button>
        </>}
        columns={[
          {id: "device", label: "Device", fixed: true, sort: m => device(m.device_id)?.name, cell: m => <a className="nowrap" href={"/devices?device=" + m.device_id}>{device(m.device_id)?.name ?? m.device_id}</a>},
          {id: "status", label: "Status", sort: m => device(m.device_id)?.online, cell: m => { const d = device(m.device_id); return d && <span className="nowrap"><span className={d.online ? "dot on" : "dot"} />{d.online ? "Online" : "Offline"}</span>; }},
          {id: "membership", label: "Membership", sort: m => m.approved, cell: m => <Badge kind={m.approved ? "approved" : "pending"}>{m.approved ? "Approved" : "Pending"}</Badge>},
          {id: "health", label: "Health", sort: m => { const d = device(m.device_id); return d && healthOf(d)[0]; }, cell: m => { const d = device(m.device_id); return d && <DeviceHealth d={d} />; }},
          {id: "pool", label: "Address here", sort: m => fabric.data?.addresses[m.device_id], cell: m => <code>{fabric.data?.addresses[m.device_id] || device(m.device_id)?.ip}</code>},
          {id: "ip", label: "Network IP", off: true, sort: m => device(m.device_id)?.ip, cell: m => <code>{device(m.device_id)?.ip}</code>},
          {id: "paths", label: "Paths", cell: m => m.approved && <MemberPath paths={paths.data} network={id} device={m.device_id} />},
          {id: "owner", label: "Owner", off: true, sort: m => device(m.device_id)?.user, cell: m => device(m.device_id)?.user},
          {id: "requested", label: "Requested", off: true, sort: m => m.requested_at, cell: m => when(m.requested_at)},
        ]}
        actions={m => { const d = device(m.device_id); return canEdit && <>
          {d?.state === "pending" ? <a href="/devices?tab=approvals">Review device</a> : !m.approved && <button onClick={() => approve(m.device_id)}>Approve</button>}
          <button className="ghost" onClick={() => confirmAction({ title: (m.approved ? "Remove " : "Reject ") + (d?.name ?? m.device_id) + "?",
            body: m.approved ? "The device leaves this network." : "The request to join this network is rejected.", action: m.approved ? "Remove" : "Reject", danger: true })
            .then(async (ok) => ok && run(() => api.del(path + "/members/" + m.device_id)))}>{m.approved ? "Remove" : "Reject"}</button>
        </>; }}
        empty={<Empty title="No members yet" action={canEdit && canKeys && <button className="ghost" onClick={() => go("access")}>Invite a device</button>}>
          Members are the devices in this network. {canEdit && available?.length ? "Add an enrolled device above, or let" : "Let"} new devices ask to join with the network ID.
        </Empty>} />}
      {tab === "access" && <>
        {settings("access")}
        {canKeys && embedded(label, <SetupKeys canEdit={canKeys} canNetwork={canEdit} network={id} />)}
      </>}
      {tab === "routing" && embedded(label, <RoutesPage canEdit={canKeys} owner={owner} fixed={id} />)}
      {tab === "firewall" && embedded(label, <Rules canEdit={canRule} network={id} />)}
      {tab === "health" && embedded(label, <>
        <NetworkHealthPanel id={id} canEdit={canRule} />
        <Posture canEdit={canRule} fixedNetwork={id} />
      </>)}
      {tab === "dns" && <NetworkDns key={id + JSON.stringify(data.dns)} path={path} rules={data.dns ?? {}} canEdit={canEdit && canRule} reload={reload} />}
      {tab === "settings" && <>
        {canEdit && <Editor key={saved + data.network.name + data.network.description} network={data.network} saved={() => {setSaved(saved + 1); reload();}} />}
        {settings("ip")}
        <section className="card"><h2>Paths between members</h2><PathPolicyForm id={id} canEdit={canEdit && canRule} saved={paths.reload} /></section>
        {canEdit && <section className="card"><h2>Delete this network</h2>
          <p>Its memberships, addresses and setup keys stop working. Devices stay enrolled.</p>
          <button className="danger" onClick={() => confirmAction({ title: "Delete " + data.network.name + "?", body: "The network and all its memberships are deleted.", action: "Delete network", danger: true })
            .then(async (ok) => ok && act(setErr, () => navigate("/networks"))(() => api.del(path)))}>Delete network</button></section>}
      </>}
      </div>
    </>}
  </Page>;
}
