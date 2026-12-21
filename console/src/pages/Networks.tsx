import NetworkDns from "./NetworkDns";
import { Fabric, NetworkSettings, Routing, NetworkTabs } from "./NetworkSettings";
import {useParams} from "./security";
import { navigate, useLocation } from "../nav";
import { useEffect, useState } from "react";
import { api, Device, Rule, when } from "../api";
import { act, Badge, confirmAction, Err, Page, useLoad } from "../ui";

type Network = { id: string; name: string; description: string; pool: string; created_at: number };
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
  return <form className="card rule-editor" onSubmit={async e => {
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
    {!network && !canPool && <p className="muted">An administrator with policy permission can assign a dedicated subnet in IP management.</p>}
    <Err msg={error} />
    <div className="row">
      <button disabled={!name.trim() || (withPool && !pool.trim()) || busy}>{network ? "Save changes" : "Create network"}</button>
      <button type="button" className="ghost" onClick={cancel}>Cancel</button>
    </div>
  </form>;
}

function List({canEdit,canRule}: Permissions) {
  const {data, error} = useLoad(() => api.get<Network[]>("/networks"));
  const [create, setCreate] = useState(false);
  return <Page title="Networks" actions={canEdit && !create && <button onClick={() => setCreate(true)}>New network</button>}>
    <p className="muted">Group devices on the encrypted mesh. Approve join requests and choose which connections each network can make.</p>
    {create && <Editor canPool={canRule} cancel={() => setCreate(false)} saved={() => setCreate(false)} />}
    <Err msg={error} />
    {data && (data.length ? <table>
      <thead><tr><th>Network</th><th>Network ID</th><th>Device subnet</th><th>Description</th><th>Created</th></tr></thead>
      <tbody>{data.map(n => <tr key={n.id}>
        <td><a href={"/networks?id=" + n.id}>{n.name}</a></td>
        <td><code>{n.id}</code></td><td><code>{n.pool || "Shared"}</code></td><td>{n.description}</td><td>{when(n.created_at)}</td>
      </tr>)}</tbody>
    </table> : <div className="card">No networks yet. Creating one leaves existing device access unchanged.</div>)}
  </Page>;
}

function Detail({id, canEdit, canRule,canKeys}: Permissions & {id: string}) {
  const path = "/networks/" + id;
  const selector = "network:" + id;
  const {params,change}=useParams();
  const tab=params.get("tab")||"overview";
  const fabric=useLoad(()=>api.get<Fabric>(path+"/fabric"),[id]);
  const {data, error, reload} = useLoad(() => api.get<{network: Network; dns:Record<string,string>; members: Member[]}>(path), [id]);
  const devices = useLoad(() => api.get<Device[]>("/devices"));
  const rules = useLoad(() => api.get<Rule[]>("/rules"));
  const [editing, edit] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);
  const [choice, choose] = useState("");
  const run = act(setErr, () => {choose(""); reload(); devices.reload();fabric.reload();});
  const approve = (device: string) => run(() => api.put(path + "/members/" + device, {}));
  const available = devices.data?.filter(d => d.state === "approved" && !data?.members.some(m => m.device_id === d.id));
  const approved = data?.members.filter(m => m.approved) ?? [];
  const online = new Set(devices.data?.filter(d => d.online).map(d => d.id));
  const describe = (value:string) => {
    if(value===selector)return data?.network.name??value;
    if(value.startsWith("device:"))return devices.data?.find(d=>d.id===value.slice(7))?.name??value;
    return value==="*"?"All devices":value.replace(/^net:/,"");
  };
  const related = rules.data?.filter(r => r.src.includes(selector) || r.dst.includes(selector));
  return <Page title={data?.network.name ?? "Network"} actions={<>
    <a href="/networks">All networks</a>
    <a href={"/health-checks?network="+id}>Health checks</a>
    <a href={"/activity?q="+id}>Activity</a>
    <button className="ghost" onClick={() => {reload(); devices.reload(); rules.reload();fabric.reload();}}>Refresh</button>
    {canEdit && data && <button onClick={() => edit(true)}>Edit network</button>}
  </>}>
    <Err msg={error ?? devices.error ?? rules.error ?? fabric.error ?? err} />
    {data && <>
      {editing && <Editor network={data.network} cancel={() => edit(false)} saved={() => {edit(false); reload();}} />}
      <NetworkTabs tab={tab} select={tab=>change({tab})}/>
      <div className="sec">
      {tab==="overview"&&<>
      <div className="row wrap">
        {canEdit && !editing && <button className="ghost" onClick={()=>edit(true)}>Edit name and description</button>}
        <button className="ghost" onClick={()=>change({tab:"dns"})}>DNS settings · {Object.keys(data.dns??{}).length} rules</button>
      </div>
      {data.network.description&&<p>{data.network.description}</p>}
      <div className="card network-overview">
        <div className="row wrap"><strong>Network ID</strong><code>{id}</code>
          <button className="ghost" onClick={async () => {
            try { await navigator.clipboard.writeText(id); setCopied(true); }
            catch { setErr("Select the network ID and copy it manually."); }
          }}>{copied ? "Copied" : "Copy ID"}</button>
        </div>
        <div className="network-stats">
          <span><strong>{fabric.data?.pool||"Shared"}</strong> Address pool</span>
          <span><strong>{approved.filter(m => online.has(m.device_id)).length}</strong> Online</span>
          <span><strong>{data.members.length - approved.length}</strong> Pending</span>
          <span><strong>{related?.filter(r => r.enabled).length ?? 0}</strong> Active rules</span>
        </div>
        <div className="muted">{fabric.data?.discoverable?"New devices can request access with this ID using your organization’s agent.":"Enroll devices first or enable discovery in Enrollment."} Existing access rules still apply.</div>
      </div>
      </>}
      {tab==="dns"&&<NetworkDns key={id+JSON.stringify(data.dns)} path={path} rules={data.dns??{}} canEdit={canEdit&&canRule} reload={reload}/>}
      {fabric.data&&["ip","enrollment"].includes(tab)&&<NetworkSettings key={tab+JSON.stringify(fabric.data)} tab={tab} id={id} config={fabric.data} devices={devices.data||[]} canConfigure={canRule&&canEdit} canInvite={canEdit&&canKeys} reload={fabric.reload}/>}
      {tab==="routing"&&fabric.data&&<Routing config={fabric.data} devices={devices.data||[]} id={id} rules={related||[]} canRule={canRule}/>}
      {(tab==="overview"||tab==="members")&&<section className="sec-box">
      <h2>Members · {data.members.filter(m => m.approved).length} approved</h2>
      {canEdit && !!available?.length && <div className="row wrap">
        <select aria-label="Device to add" value={choice} onChange={e => choose(e.target.value)}>
          <option value="">Select an enrolled device</option>
          {available.map(d => <option key={d.id} value={d.id}>{d.name} · {d.ip}</option>)}
        </select>
        <button disabled={!choice} onClick={() => approve(choice)}>Add device</button>
      </div>}
      {data.members.length ? <div className="sec-scroll"><table><thead><tr><th>Device</th><th>Network IP</th><th>Mesh address</th><th>Membership</th><th>Device health</th><th>Requested</th><th /></tr></thead>
        <tbody>{data.members.map(m => {
          const d = devices.data?.find(d => d.id === m.device_id);
          return <tr key={m.device_id}>
            <td><a href={"/devices?device=" + m.device_id}>{d?.name ?? m.device_id}</a> {d && (d.online ? " · Online" : " · Offline")}</td>
            <td>{fabric.data?.addresses[m.device_id]||"—"}</td>
            <td>{d?.ip}</td><td><Badge kind={m.approved ? "approved" : "pending"}>{m.approved ? "Approved" : "Pending"}</Badge></td>
            <td>{d?.quarantine ? <Badge kind="revoked">Quarantined</Badge> :
              d?.posture?.length ? <span title={d.posture.map(p => p.name + " · " + p.detail).join("\n")}>
                {d.posture.filter(p => p.ok).length} of {d.posture.length} passed
              </span> : "Awaiting report"}</td>
            <td>{when(m.requested_at)}</td>
            <td className="row-actions">{canEdit && <>
              {d?.state==="pending"?<a href={"/devices?device="+d.id}>Review device</a>:!m.approved && <button onClick={() => approve(m.device_id)}>Approve</button>}
              <button className="ghost" onClick={() => confirmAction({ title: (m.approved ? "Remove " : "Reject ") + (d?.name ?? m.device_id) + "?",
                body: m.approved ? "The device leaves this network." : "The request to join this network is rejected.", action: m.approved ? "Remove" : "Reject", danger: true })
                .then(async (ok) => ok && run(() => api.del(path + "/members/" + m.device_id)))}>{m.approved ? "Remove" : "Reject"}</button>
            </>}</td>
          </tr>;
        })}</tbody>
      </table></div> : <p className="muted">No devices or pending requests.</p>}
      </section>}
      {(tab==="overview"||tab==="access")&&<section className="sec-box">
      <div className="network-heading"><h2>Network access</h2>
        <a href={"/firewall-rules?tab=reach&src=network:"+id+"&dst=network:"+id}>View firewall matrix</a>{" · "}
        {canRule && <><a href={"/health-checks?network="+id}>Network health policies</a>{" · "}<a href={"/firewall-rules?network=" + id}>Create policy</a></>}
      </div>
      <p>Choose mesh peers, a routed subnet or an internet exit in the policy editor. Review gateway availability in the <a href={"/settings?tab=routing&network="+id}>network routing table</a>.</p>
      {related?.length ? <div className="sec-scroll"><table><thead><tr><th>Rule</th><th>From</th><th>To</th><th>Ports</th><th>Health checks</th></tr></thead>
        <tbody>{related.map(r => <tr key={r.id}><td>{canRule?<a href={"/firewall-rules?edit="+r.id}>{r.name}</a>:r.name} · {r.enabled ? r.action : "Disabled"}</td><td>{r.src.map(describe).join(", ")}</td><td>{r.dst.map(describe).join(", ")}</td><td>{r.ports.join(", ")}</td><td>{r.require_posture?.join(", ") || "—"}</td></tr>)}</tbody>
      </table></div> : <p className="muted">No rules reference this network directly.</p>}
      </section>}
      </div>
      {tab==="overview"&&canEdit && <button style={{marginTop:32}} className="danger" onClick={() => confirmAction({ title: "Delete " + data.network.name + "?", body: "The network and all its memberships are deleted.", action: "Delete network", danger: true })
        .then(async (ok) => ok && act(setErr, () => navigate("/networks"))(() => api.del(path)))}>Delete network</button>}
    </>}
  </Page>;
}
