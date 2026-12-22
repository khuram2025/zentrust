import { useEffect } from "react";
import { DeviceName, Issues, Refresh, State, status, useParams, useSecurity } from "./security";
import { Icon } from "../icons";
import { api, Me } from "../api";
import { Attention } from "../attention";
import { Err, Page, useLoad } from "../ui";

interface Ov {
  version: string;
  devices: Record<string, number>;
  online: number;
  users: number;
  rules: number;
  pin: string;
  map_key: string;
  device_url: string;
  edges: string[];
  overlay_net: string;
}

export default function Overview({ me }: { me: Me }) {
  const { data, error } = useLoad(() => api.get<Ov>("/overview"));
  const security=useSecurity();
  const {params,change}=useParams();
  const devices=security.devices.filter(d=>d.state!=="revoked");
  const approved=devices.filter(n=>n.state==="approved");
  const online=approved.filter(n=>n.online);
  // Being offline alone is normal for laptops and needs no action; nor does a failed check that only reports.
  const alerts=devices.filter(n=>!!n.quarantine || n.state==="pending" || n.health.some(c=>c.ok===false&&c.enforced));
  const networks=[...new Set(approved.flatMap(n=>Object.keys(n.networks||{})))];
  // with no checks applying to any device, "0 compliant" would read as a failure
  const unchecked=approved.every(n=>!n.health.length);
  const categories:{title:string;icon:string;rows:typeof devices;info:string;count?:string}[]=[
    {title:"Devices",icon:"devices",rows:devices,info:online.length+" online · "+devices.filter(n=>n.state==="pending").length+" pending"},
    {title:"Compliant",icon:"posture",rows:approved.filter(n=>status(n)==="Compliant"),...(unchecked?{count:"—",info:"No health checks configured"}:
      {info:approved.filter(n=>!n.health.length).length+" without checks"})},
    {title:"Quarantined",icon:"lock",rows:approved.filter(n=>n.quarantine),info:"Restricted devices"},
    {title:"Alerts",icon:"audit",rows:alerts,info:"Devices needing attention"}
  ];
  const selected=categories.find(c=>c.title===params.get("show"))??categories[0];
  const visible=selected.rows.filter(n=>[n.name,n.ip,n.os,...n.tags].join(" ").toLowerCase().includes((params.get("q")||"").toLowerCase()));
  useEffect(()=>{document.title="Security dashboard · ZenTrust"},[]);
  return <Page title="Overview" description="Devices across all networks: who is compliant, who is online, and what needs attention." actions={<Refresh time={security.data?.at} reload={security.reload}/>}>
    <Err msg={error || security.error}/>
    <Attention me={me}/>
    {security.data && <div className="sec">
      <div className="sec-cards">{categories.map(c=><button key={c.title} className="ghost" aria-pressed={c===selected}
        onClick={()=>change({show:c.title,q:""})}><div><Icon name={c.icon} size={18}/>{c.title}</div>
        <b>{c.count??c.rows.length}</b><span>{c.info}</span></button>)}</div>
      <section className="sec-box">
        <div className="sec-line"><h2>Network health</h2><a href="/policy?tab=reach">Reach →</a></div>
        {[...networks,""].map(id=>{
          const nodes=approved.filter(n=>id?n.networks?.[id]:!Object.keys(n.networks||{}).length);
          if(!nodes.length)return null;
          const up=nodes.filter(n=>n.online).length;
          const isolated=nodes.filter(n=>n.quarantine).length;
          return <div className="sec-net" key={id}>
            {id?<a href={"/networks?id="+id}>{nodes[0].networks?.[id]}</a>:<strong>Ungrouped</strong>}
            <span>{up} / {nodes.length} online</span>
            <progress aria-label="Online members" max={nodes.length} value={up}/>
            <span>{isolated} quarantined</span>
            <span>{nodes.filter(n=>Object.keys(n.peers||{}).length).length} with peer access</span>
          </div>
        })}
        {!approved.length&&<p>No approved devices yet.</p>}
      </section>
      <div className="sec-line"><h2>{selected.title}</h2>
        <input type="search" placeholder="Search devices" aria-label="Search devices" value={params.get("q")||""} onChange={e=>change({q:e.target.value},true)}/>
      </div>
      <div className="sec-scroll"><table><thead><tr><th>Device</th><th>Status</th><th>Health</th><th>Checks passed</th><th>Details</th><th/></tr></thead>
        <tbody>{visible.map(n=><tr key={n.id}>
          <td><DeviceName node={n}/></td><td><State value={n.online?"Online":"Offline"}/></td>
          <td><State value={status(n)}/></td><td>{n.health.length?n.health.filter(h=>h.ok).length+" / "+n.health.length:"—"}</td>
          <td><Issues node={n}/></td><td><a href={"/monitor?tab=activity&q="+n.id}>Activity</a></td>
        </tr>)}</tbody>
      </table></div>
      {!visible.length&&<p className="empty">No matching devices.</p>}
    </div>}
    {data && <details className="sec-box"><summary>Controller and enrollment · {data.version} · {data.users} {data.users===1?"user":"users"} · {data.rules} active {data.rules===1?"rule":"rules"}</summary>
          <h2>Enrolling devices</h2>
          <p className="muted">On Windows, install Windows Connect and enter a network ID or invitation; the <a href="/my-devices">My devices</a> page has the download. Linux devices need the controller address and its key pin:</p>
          <dl className="facts">
            <dt>Controller</dt><dd><code>{data.device_url}</code></dd>
            <dt>Pin</dt><dd><code className="copy">{data.pin}</code></dd>
            <dt>Linux server</dt><dd><code>zt-node enrol --controller {data.device_url} --pin {data.pin} --setup-key KEY</code></dd>
            <dt>Linux laptop</dt><dd><code>zt-node enrol --controller {data.device_url} --pin {data.pin} --user USERNAME</code></dd>
          </dl>
          <h2>Controller</h2>
          <dl className="facts">
            <dt>Version</dt><dd>{data.version}</dd>
            <dt>Network IP range</dt><dd>{data.overlay_net}</dd>
            <dt>Relays</dt><dd>{data.edges.join(", ")}</dd>
            <dt>Map signing key</dt><dd><code>{data.map_key}</code></dd>
          </dl>
    </details>}
  </Page>;
}
